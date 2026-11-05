"""Data-only validation of the independent V2 Guest-rendered byte export.

No event, VM, audit, network or policy APIs. V1 correlation is deliberately absent.
A validated transport is Guest-reported provenance, never independent identity.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import datetime as dt
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import xml.etree.ElementTree as ET

REQUEST_SCHEMA = "CNG_SECURITY5157_READER_REQUEST_V2"
SCHEMA = "CNG_SECURITY5157_READER_DIAGNOSTIC_V2"
EXPORT_SCHEMA = "CNG_SECURITY5157_READER_EXPORT_V2"
START = "134383241287479678"
END = "134383241289915855"
START_UTC = "2026-11-05T03:48:48.7479678Z"
END_UTC = "2026-11-05T03:48:48.9915855Z"
XPATH = ("*[System[(EventID=5157) and TimeCreated[@SystemTime >= '" + START_UTC
         + "' and @SystemTime <= '" + END_UTC + "']]]")
WINDOW = dict(StartFileTime=START, EndFileTime=END, StartUtc=START_UTC,
              EndUtc=END_UTC, XPath=XPATH, Channel="Security", PathType="LogName",
              ReverseDirection=False, TolerateQueryErrors=False)
SETTINGS = dict(PerCallMaxMs=2000, TotalBudgetMs=3000, MaxAttempts=64, MaxRecords=64,
                MaxXmlBytes=32768, MaxTotalXmlBytes=524288, AutomaticRetry=False,
                BatchSizeChanged=False, HardDeadline=False)
PROVENANCE = dict(Kind="GUEST_SAVED_TOXML_UTF8_NO_BOM", GuestSavedRenderedBytes=True,
                  GuestSavedRenderedBytesTransported=False,
                  IndependentGuestIdentityProved=False, ProcessIdentityProved=False,
                  NoBlockProved=False, ProductionAuthorized=False, HardDeadline=False)
SID = "S-1-5-21-3004590264-1843702673-2202981626-1001"
FACTS = dict(Sid=SID, Manufacturer="Microsoft Corporation", Model="Virtual Machine",
             ComputerName="DESKTOP-PKUS0NG", Build="26300", PhysicalNICs=0,
             IsAdministrator=True, TimeZone="China Standard Time")
NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
MAX_ENVELOPE = 2097152
MAX_METADATA = 262144
HASH = re.compile(r"[0-9A-F]{64}\Z")
NONCE = re.compile(r"[0-9a-f]{32}\Z")
NAME = re.compile(r"record-(?:0[0-5][0-9]|06[0-3])\.xml\Z")
DATA_NAMES = ("ProcessID", "Application", "Direction", "SourceAddress", "SourcePort",
              "DestAddress", "DestPort", "Protocol", "FilterRTID", "LayerRTID")
PHASES = {"Create", "BatchSize", "Read", "ToXml", "Capture", "Save", "DisposeRecord", "DisposeReader"}
ERROR_PHASES = PHASES | {"Clock", "PostGuestGuard", "SourceRecheck"}


class EvidenceError(ValueError):
    """Closed contract or byte validation failure."""


def require(condition, message):
    if not condition:
        raise EvidenceError(message)


def closed(value, keys, label):
    require(type(value) is dict and set(value) == set(keys), label + ": keys/type")
    return value


def text(value, label, maximum=4096):
    require(type(value) is str and len(value) <= maximum, label + ": text")
    try:
        value.encode("utf-8", errors="strict")
    except UnicodeError as exc:
        raise EvidenceError(label + ": scalar") from exc
    return value


def integer(value, label, low=0, high=2**63 - 1):
    require(type(value) is int and low <= value <= high, label + ": integer")
    return value


def boolean(value, label):
    require(type(value) is bool, label + ": boolean")
    return value


def exact(value, expected, label):
    require(type(value) is type(expected) and value == expected, label + ": fixed value/type")


def fixed_object(value, expected, label):
    closed(value, expected, label)
    for k, v in expected.items():
        exact(value[k], v, label + "." + k)


def sha(data):
    return hashlib.sha256(data).hexdigest().upper()


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON property: " + key)
        result[key] = value
    return result


def _reject_constant(value):
    raise EvidenceError("nonfinite JSON: " + value)


def _strict_json(raw, maximum, label):
    require(type(raw) is bytes and len(raw) <= maximum, label + ": byte bound/type")
    require(not raw.startswith(b"\xef\xbb\xbf"), label + ": BOM")
    try:
        result = json.loads(raw.decode("utf-8", errors="strict"), object_pairs_hook=_pairs,
                            parse_constant=_reject_constant)
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise EvidenceError(label + ": JSON/encoding") from exc
    return result


def utc_filetime(raw):
    text(raw, "UTC", 64)
    match = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?Z", raw)
    require(match is not None, "UTC syntax")
    fraction = match[2] or ""
    require(not any(c != "0" for c in fraction[7:]), "UTC precision")
    try:
        instant = dt.datetime.strptime(match[1], "%Y-%m-%dT%H:%M:%S")
        delta = instant - dt.datetime(1601, 1, 1)
    except ValueError as exc:
        raise EvidenceError("UTC value") from exc
    require(delta.days >= 0, "UTC before FILETIME")
    return (delta.days * 86400 + delta.seconds) * 10_000_000 + int(fraction[:7].ljust(7, "0") or "0")


def unsigned(raw, maximum, allow_hex=False):
    text(raw, "unsigned", 32)
    if allow_hex and re.fullmatch(r"0[xX][0-9a-fA-F]{1,16}", raw):
        value = int(raw[2:], 16)
    else:
        require(re.fullmatch(r"0|[1-9][0-9]{0,19}", raw) is not None, "unsigned syntax")
        value = int(raw)
    require(value <= maximum, "unsigned overflow")
    return value


def parse_rendered_xml(xml_bytes):
    require(type(xml_bytes) is bytes and len(xml_bytes) <= 32768, "XML byte bound/type")
    require(not xml_bytes.startswith(b"\xef\xbb\xbf"), "XML BOM")
    try:
        xml = xml_bytes.decode("utf-8", errors="strict")
    except UnicodeError as exc:
        raise EvidenceError("XML strict UTF8") from exc
    require(re.search(r"<!\s*(?:DOCTYPE|ENTITY)\b", xml, re.IGNORECASE) is None, "XML DTD/entity prohibited")
    declaration = re.match(r"\s*<\?xml\s+[^?]*encoding\s*=\s*['\"]([^'\"]+)['\"]", xml, re.IGNORECASE)
    require(declaration is None or declaration[1].lower() in {"utf-8", "utf8"}, "XML encoding declaration")
    try:
        root = ET.fromstring(xml)
    except (ET.ParseError, ValueError) as exc:
        raise EvidenceError("XML parse") from exc
    require(root.tag == NS + "Event", "XML root")
    systems, event_data = root.findall(NS + "System"), root.findall(NS + "EventData")
    require(len(systems) == len(event_data) == 1, "XML shape")
    system = systems[0]

    def one(name):
        nodes = system.findall(NS + name)
        require(len(nodes) == 1, "XML duplicate/missing " + name)
        return nodes[0]

    provider = one("Provider")
    require(provider.get("Name") == "Microsoft-Windows-Security-Auditing" and
            (provider.get("Guid") or "").upper() == "{54849625-5478-4994-A5BA-3E3B0328C30D}", "XML provider")
    event_id, channel = one("EventID"), one("Channel")
    require(len(event_id) == len(channel) == 0 and event_id.text == "5157" and channel.text == "Security", "XML ID/channel")
    event_time = one("TimeCreated").get("SystemTime")
    event_ft = utc_filetime(event_time)
    require(int(START) <= event_ft <= int(END), "XML outside inclusive window")
    record = one("EventRecordID")
    require(len(record) == 0, "XML record ID shape")
    record_id = record.text or ""
    unsigned(record_id, 2**64 - 1)
    execution = system.findall(NS + "Execution")
    require(len(execution) <= 1, "XML duplicate Execution")
    system_pid = execution[0].get("ProcessID") if execution else None
    if system_pid is not None:
        unsigned(system_pid, 2**32 - 1)
    fields = {}
    for node in event_data[0]:
        require(node.tag == NS + "Data", "XML EventData child")
        name = node.get("Name")
        require(type(name) is str and name and name not in fields, "XML duplicate/unnamed data")
        require(len(node) == 0, "XML nested data")
        value = node.text or ""
        text(value, "XML field")
        require(re.search(r"[\x00-\x1f\x7f]", value) is None, "XML control field")
        if name == "ProcessID":
            unsigned(value, 2**32 - 1, True)
        elif name in {"SourcePort", "DestPort"}:
            unsigned(value, 65535)
        elif name == "Protocol":
            unsigned(value, 255)
        elif name in {"FilterRTID", "LayerRTID"}:
            unsigned(value, 2**64 - 1)
        elif name == "Direction":
            require(value in {"%%14592", "%%14593"}, "XML Direction")
        elif name == "Application":
            require(bool(value), "XML Application")
        elif name in {"SourceAddress", "DestAddress"}:
            try:
                ipaddress.ip_address(value)
            except ValueError as exc:
                raise EvidenceError("XML address") from exc
        fields[name] = value
    return dict(EventRecordID=record_id, TimeCreated=event_time, TimeCreatedFileTime=str(event_ft),
                SystemExecutionProcessID=system_pid, EventData=fields,
                RawTuple={name: fields.get(name) for name in DATA_NAMES},
                ProcessIdSource="EventData.ProcessID", ProcessIdentityProved=False)


def _facts(value, label):
    closed(value, set(FACTS) | {"Utc"}, label)
    for key, expected in FACTS.items():
        require(type(value[key]) is type(expected), label + "." + key + ": type")
    utc_filetime(value["Utc"])
    return all(value[k] == v for k, v in FACTS.items())


def _error(value):
    closed(value, {"Phase", "FullyQualifiedErrorId", "CategoryInfo", "Chain", "ChainTruncated"}, "error")
    require(type(value["Phase"]) is str and value["Phase"] in ERROR_PHASES, "error phase")
    text(value["FullyQualifiedErrorId"], "error ID", 1024)
    text(value["CategoryInfo"], "error category", 1024)
    boolean(value["ChainTruncated"], "error chain truncation")
    require(type(value["Chain"]) is list and 1 <= len(value["Chain"]) <= 8, "error chain count")
    for entry in value["Chain"]:
        closed(entry, {"Type", "Message", "MessageTruncated", "HResultAvailable", "HResult", "HResultHex",
                       "NativeErrorCodeAvailable", "NativeErrorCode"}, "exception")
        require(bool(text(entry["Type"], "exception type", 1024)), "exception empty type")
        text(entry["Message"], "exception message", 1024)
        boolean(entry["MessageTruncated"], "exception message truncation")
        if boolean(entry["HResultAvailable"], "HResult available"):
            hr = integer(entry["HResult"], "HResult", -(2**31), 2**31 - 1)
            exact(entry["HResultHex"], f"0x{hr & 0xffffffff:08X}", "HResult hex")
        else:
            require(entry["HResult"] is entry["HResultHex"] is None, "unavailable HResult")
        if boolean(entry["NativeErrorCodeAvailable"], "native code available"):
            integer(entry["NativeErrorCode"], "native code", -(2**31), 2**31 - 1)
        else:
            require(entry["NativeErrorCode"] is None, "unavailable native code")


def _diagnostic(d, files):
    closed(d, {"Settings", "Runtime", "ReaderCreateAttempted", "ReaderCreated", "BatchSize", "ReadAttempts", "CapturedBytes",
               "ElapsedMs", "Exhausted", "Complete", "Truncated", "Malformed", "TotalBudgetExceeded", "ReadExceptionObserved",
               "ExceptionPhase", "FirstReadStartedElapsedMs", "FirstReadFinishedElapsedMs", "RequestedReadTimeoutMs",
               "PrimaryError", "CleanupErrors", "Phases", "Records"}, "diagnostic")
    fixed_object(d["Settings"], SETTINGS, "settings")
    closed(d["Runtime"], {"PowerShellVersion", "ClrVersion", "EventLogReaderAssembly", "EventLogReaderAssemblyVersion"}, "runtime")
    for key, value in d["Runtime"].items():
        text(value, "runtime." + key)
    for key in ("ReaderCreateAttempted", "ReaderCreated", "Exhausted", "Complete", "Truncated", "Malformed", "TotalBudgetExceeded", "ReadExceptionObserved"):
        boolean(d[key], key)
    attempts = integer(d["ReadAttempts"], "attempts", 0, 64)
    captured = integer(d["CapturedBytes"], "captured", 0, 524288)
    elapsed = integer(d["ElapsedMs"], "elapsed")
    exact(d["TotalBudgetExceeded"], elapsed >= 3000, "budget flag")
    require(d["ReaderCreateAttempted"], "creation must be attempted")
    if d["BatchSize"] is not None:
        integer(d["BatchSize"], "BatchSize", 1, 2**31 - 1)
    if attempts:
        require(d["ReaderCreated"] and d["BatchSize"] is not None, "attempt without reader/batch readback")
        first_start = integer(d["FirstReadStartedElapsedMs"], "first start", 0, 2999)
        first_end = integer(d["FirstReadFinishedElapsedMs"], "first end", first_start, elapsed)
    else:
        require(d["FirstReadStartedElapsedMs"] is d["FirstReadFinishedElapsedMs"] is None, "unattempted first timing")
    require(type(d["RequestedReadTimeoutMs"]) is list and len(d["RequestedReadTimeoutMs"]) == attempts, "timeout count")
    for value in d["RequestedReadTimeoutMs"]:
        integer(value, "timeout", 1, 2000)
    require(type(d["Phases"]) is list and len(d["Phases"]) <= 450, "phase count")
    previous = 0
    reads = []
    phase_names = []
    for phase in d["Phases"]:
        closed(phase, {"Phase", "BeforeMs", "AfterMs"}, "phase")
        require(type(phase["Phase"]) is str and phase["Phase"] in PHASES, "phase name")
        before = integer(phase["BeforeMs"], "phase before", previous, elapsed)
        after = integer(phase["AfterMs"], "phase after", before, elapsed)
        previous = after
        phase_names.append(phase["Phase"])
        if phase["Phase"] == "Read":
            reads.append(phase)
    require(phase_names and phase_names[0] == "Create" and phase_names.count("Create") == 1, "one creation phase")
    require(phase_names.count("DisposeReader") == int(d["ReaderCreated"]), "reader disposal phase")
    require(len(reads) == attempts, "read phases/attempts")
    if attempts:
        require(reads[0]["BeforeMs"] == first_start and reads[0]["AfterMs"] == first_end, "first read timing")
    for read, timeout in zip(reads, d["RequestedReadTimeoutMs"]):
        exact(timeout, min(2000, 3000 - read["BeforeMs"]), "remaining timeout")
    if d["PrimaryError"] is not None:
        _error(d["PrimaryError"])
        exact(d["ExceptionPhase"], d["PrimaryError"]["Phase"], "exception phase")
    else:
        require(d["ExceptionPhase"] is None, "exception phase without error")
    exact(d["ReadExceptionObserved"], d["PrimaryError"] is not None and d["PrimaryError"]["Phase"] == "Read", "read exception flag")
    require(type(d["CleanupErrors"]) is list and len(d["CleanupErrors"]) <= 8, "cleanup count")
    for error in d["CleanupErrors"]:
        _error(error)
    if d["ReadExceptionObserved"]:
        require(not d["Exhausted"], "throw cannot exhaust")
    if d["Exhausted"]:
        require(reads and reads[-1]["AfterMs"] < 3000 and not d["ReadExceptionObserved"], "exhaustion must precede budget")
    require(type(d["Records"]) is list and len(d["Records"]) <= min(64, attempts), "record count")
    require(len(files) == len(d["Records"]) + 1, "exact file count")
    require(list(files) == [f"record-{i:03}.xml" for i in range(len(d["Records"]))] + ["metadata.json"], "exact file order")
    require(not d["Exhausted"] or attempts == len(d["Records"]) + 1,
            "exhaustion requires one null read after the saved records")
    events = []
    total = 0
    malformed = False
    truncated = False
    for index, record in enumerate(d["Records"]):
        closed(record, {"Name", "OriginalLength", "Length", "Sha256", "RawSha256", "Truncated", "GuestReadbackVerified", "ValidationErrors"}, "record")
        name = f"record-{index:03}.xml"
        exact(record["Name"], name, "record filename")
        require(name in files, "record file missing")
        length = integer(record["Length"], "record length", 0, 32768)
        original = integer(record["OriginalLength"], "original length", length, 2**31 - 1)
        require(length == len(files[name]) and record["Sha256"] == sha(files[name]), "record byte descriptor")
        exact(record["GuestReadbackVerified"], True, "record disk readback")
        exact(record["Truncated"], original != length, "record truncation")
        require(type(record["ValidationErrors"]) is list and len(record["ValidationErrors"]) <= 32, "record validation errors")
        for error in record["ValidationErrors"]:
            text(error, "record error", 1024)
        if record["Truncated"]:
            truncated = True
            require(record["RawSha256"] is None and not record["ValidationErrors"], "truncated XML cannot be trusted/parsed")
            try:
                files[name].decode("utf-8", errors="strict")
            except UnicodeError as exc:
                raise EvidenceError("invalid scalar prefix") from exc
            events.append(None)
        else:
            exact(record["RawSha256"], record["Sha256"], "full raw hash")
            try:
                parsed = parse_rendered_xml(files[name])
            except EvidenceError:
                require(record["ValidationErrors"] and d["Malformed"], "unreported malformed XML")
                malformed = True
                parsed = None
            else:
                require(not record["ValidationErrors"], "false XML validation failure")
            events.append(parsed)
        total += length
    exact(captured, total, "captured total")
    require(not truncated or d["Truncated"], "unreported truncation")
    exact(d["Malformed"], malformed, "malformed flag")
    if (attempts == 64 or len(d["Records"]) == 64 or total == 524288) and not d["Exhausted"]:
        require(d["Truncated"], "cap must be incomplete/truncated")
    complete = (d["ReaderCreated"] and d["Exhausted"] and not d["Truncated"] and not d["Malformed"] and
                not d["TotalBudgetExceeded"] and d["PrimaryError"] is None and not d["CleanupErrors"])
    if complete:
        # Successful reads have no separate result field in the trace. Bind each
        # ordered group to one already-validated contiguous record/file, then
        # require the sole final null read and reader disposal. Counts alone can
        # accept lost captures as an exhausted empty window. Partial failures
        # have shorter traces and retain their existing incomplete semantics.
        expected = ["Create", "BatchSize"]
        expected += ["Read", "ToXml", "Capture", "Save", "DisposeRecord"] * len(d["Records"])
        expected += ["Read", "DisposeReader"]
        require(phase_names == expected, "complete phase trace does not bind saved records")
    exact(d["Complete"], complete, "complete semantics")
    return events


def validate_export(envelope_bytes: bytes, *, nonce: str, source_sha256: str) -> dict:
    require(type(nonce) is str and NONCE.fullmatch(nonce), "expected nonce")
    require(type(source_sha256) is str and HASH.fullmatch(source_sha256), "expected source hash")
    envelope = _strict_json(envelope_bytes, MAX_ENVELOPE, "envelope")
    closed(envelope, {"Schema", "Nonce", "SourceSha256", "Files", "Finalization"}, "envelope")
    exact(envelope["Schema"], EXPORT_SCHEMA, "envelope schema")
    exact(envelope["Nonce"], nonce, "nonce")
    exact(envelope["SourceSha256"], source_sha256, "source binding")
    require(type(envelope["Files"]) is list and 1 <= len(envelope["Files"]) <= 65, "file count")
    files = {}
    for entry in envelope["Files"]:
        closed(entry, {"Name", "Length", "Sha256", "Base64"}, "file")
        name = text(entry["Name"], "filename", 32)
        require((name == "metadata.json" or NAME.fullmatch(name)) and name not in files, "filename duplicate/unknown/traversal")
        bound = MAX_METADATA if name == "metadata.json" else 32768
        length = integer(entry["Length"], "file length", 0, bound)
        require(type(entry["Sha256"]) is str and HASH.fullmatch(entry["Sha256"]), "file hash syntax")
        encoded = text(entry["Base64"], "Base64", ((bound + 2) // 3) * 4)
        try:
            data = base64.b64decode(encoded, validate=True)
        except (ValueError, binascii.Error) as exc:
            raise EvidenceError("invalid Base64") from exc
        require(base64.b64encode(data).decode("ascii") == encoded, "noncanonical Base64")
        require(len(data) == length and sha(data) == entry["Sha256"], "file length/hash mismatch")
        files[name] = data
    require("metadata.json" in files, "metadata missing")
    require(sum(len(data) for name, data in files.items() if name != "metadata.json") <= 524288, "total XML bound")
    metadata = _strict_json(files["metadata.json"], MAX_METADATA, "metadata")
    closed(metadata, {"Schema", "Nonce", "SourceSha256", "Window", "Diagnostic", "GuestBefore", "GuestAfter",
                      "PostGuestGuardPassed", "SourceUnchanged", "Provenance"}, "metadata")
    exact(metadata["Schema"], SCHEMA, "metadata schema")
    exact(metadata["Nonce"], nonce, "metadata nonce")
    exact(metadata["SourceSha256"], source_sha256, "metadata source")
    fixed_object(metadata["Window"], WINDOW, "window")
    require(utc_filetime(START_UTC) == int(START) and utc_filetime(END_UTC) == int(END), "fixed window round trip")
    fixed_object(metadata["Provenance"], PROVENANCE, "provenance")
    before_ok = _facts(metadata["GuestBefore"], "GuestBefore")
    require(before_ok, "initial Guest guard")
    after_ok = metadata["GuestAfter"] is not None and _facts(metadata["GuestAfter"], "GuestAfter")
    post_guard = boolean(metadata["PostGuestGuardPassed"], "post guard")
    require(post_guard == after_ok, "post Guest guard semantics")
    source_unchanged = boolean(metadata["SourceUnchanged"], "source recheck")
    events = _diagnostic(metadata["Diagnostic"], files)
    errors = metadata["Diagnostic"]["CleanupErrors"]
    require(post_guard or any(e["Phase"] == "PostGuestGuard" for e in errors), "missing post guard error")
    require(source_unchanged or any(e["Phase"] == "SourceRecheck" for e in errors), "missing source recheck error")
    core_complete = metadata["Diagnostic"]["Complete"] and post_guard and source_unchanged
    require(not metadata["Diagnostic"]["Complete"] or core_complete, "complete with failed source/guard")
    final = closed(envelope["Finalization"], {"ObservedElapsedMs", "TotalBudgetExceeded", "ReaderCompleteAfterExport", "HardDeadline"}, "finalization")
    final_elapsed = integer(final["ObservedElapsedMs"], "export elapsed", metadata["Diagnostic"]["ElapsedMs"])
    exact(final["HardDeadline"], False, "export hard deadline")
    exact(final["TotalBudgetExceeded"], final_elapsed >= 3000, "export budget")
    complete = core_complete and final_elapsed < 3000
    exact(final["ReaderCompleteAfterExport"], complete, "export complete")
    disposition = ("LATER_WINDOW_EXHAUSTED_EMPTY" if not events else "LATER_WINDOW_COMPLETE") if complete else "READER_INCOMPLETE"
    return dict(Metadata=metadata, Finalization=final, RenderedEvents=events, GuestSavedRenderedBytesTransported=True,
                DiagnosticEvidenceRecorded=True, ReaderComplete=complete,
                Availability="Available" if complete else "Unavailable", Disposition=disposition,
                IndependentGuestIdentityProved=False, ProcessIdentityProved=False, NoBlockProved=False,
                ProductionAuthorized=False, HardDeadline=False)


def _no_reparse(path: Path):
    for candidate in (path, *path.parents):
        try:
            info = candidate.lstat()
        except FileNotFoundError:
            continue
        require(not stat.S_ISLNK(info.st_mode) and not (getattr(info, "st_file_attributes", 0) & 0x400), "reparse/symlink path")


def materialize_export(envelope_bytes: bytes, destination: Path, *, nonce: str, source_sha256: str) -> dict:
    result = validate_export(envelope_bytes, nonce=nonce, source_sha256=source_sha256)
    destination = Path(destination)
    _no_reparse(destination)
    require(not destination.exists(), "destination must be new")
    # Parent must exist; no recursive creation through unverified links.
    require(destination.parent.is_dir(), "destination parent")
    destination.mkdir(mode=0o700)
    entries = _strict_json(envelope_bytes, MAX_ENVELOPE, "envelope")["Files"]
    for entry in entries:
        _no_reparse(destination)
        path = destination / entry["Name"]
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(base64.b64decode(entry["Base64"], validate=True))
            stream.flush()
            os.fsync(stream.fileno())
        _no_reparse(path)
        saved = path.read_bytes()
        require(len(saved) == entry["Length"] and sha(saved) == entry["Sha256"], "HOST readback mismatch")
    require({p.name for p in destination.iterdir()} == {e["Name"] for e in entries}, "extra HOST files")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("envelope", type=Path)
    parser.add_argument("--nonce", required=True)
    parser.add_argument("--source-sha256", required=True)
    parser.add_argument("--destination", type=Path)
    args = parser.parse_args()
    _no_reparse(args.envelope)
    require(args.envelope.stat().st_size <= MAX_ENVELOPE, "envelope disk bound")
    raw = args.envelope.read_bytes()
    kwargs = dict(nonce=args.nonce, source_sha256=args.source_sha256)
    result = materialize_export(raw, args.destination, **kwargs) if args.destination else validate_export(raw, **kwargs)
    print(json.dumps(result, ensure_ascii=True, sort_keys=True))


if __name__ == "__main__":
    main()

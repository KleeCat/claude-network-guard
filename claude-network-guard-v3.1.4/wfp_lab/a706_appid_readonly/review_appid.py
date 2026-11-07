"""Read-only independent replay of the fixed A7-06 Windows AppID fixture.

No native API, subprocess, socket or compiler is used. This verifies the recorded
path/content/query relationship and the reviewed process lifecycle, not actual
WFP filtering, signature trust or inheritance of a firewall policy.
"""

from __future__ import annotations

import argparse
import base64
from datetime import datetime
import hashlib
import json
from pathlib import Path, PureWindowsPath
import re
import struct


MAX_FILE = 4 * 1024 * 1024
SOURCE_NAMES = ("IdentityProbe.cs", "JobSupervisor.cs", "Run-ReadOnlyAppId.ps1")
# Independently reread after the PS5 compiler and held-handle identity fixes.
SOURCE_PINS = {
    "IdentityProbe.cs": "0930af72d933161c0090d3aeba3fcd5da7aee3b6ae8f2e97440234efa2b26396",
    "JobSupervisor.cs": "4dee22240c7ee8a8ecce02bc57449a7eb700368f5b05fb41646e8478c2d670ef",
    "Run-ReadOnlyAppId.ps1": "bcff283838d65e643be085f139fa558f9ad39bbbb1c1c06e1b80b7de8d32feb6",
}
ANCILLARY_PACKAGE_PINS = {
    "Preflight-CompileOnly.ps1": "215160b94d58439a63d803f0448600df57fcf2a4b12b6db23461d758ee5837c6",
    "Outer-Host-Snapshot.ps1": "2d59597e194695d795175ef6bd337ec453a7da4bd19e249358303760c5d165e1",
}


class EvidenceError(ValueError):
    pass


def need(value, message):
    if not value:
        raise EvidenceError(message)


def pairs(items):
    value = {}
    for key, item in items:
        need(key not in value, "duplicate JSON property " + key)
        value[key] = item
    return value


def parse(raw):
    return json.loads(raw, object_pairs_hook=pairs)


def read(path):
    need(path.is_file() and path.stat().st_size <= MAX_FILE, "missing/large file " + str(path.name))
    return path.read_bytes()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def stamp(value):
    result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    need(result.tzinfo is not None and result.utcoffset().total_seconds() == 0, "UTC timestamp required")
    return result


def integer(value):
    return type(value) is int


def cert_directory(raw):
    need(len(raw) >= 256 and raw[:2] == b"MZ", "PE DOS header")
    offset = struct.unpack_from("<I", raw, 60)[0]
    need(offset + 264 <= len(raw) and raw[offset:offset + 4] == b"PE\0\0", "PE header")
    optional = offset + 24
    magic = struct.unpack_from("<H", raw, optional)[0]
    need(magic in (0x10B, 0x20B), "PE optional header")
    directory = optional + (96 if magic == 0x10B else 112)
    location, size = struct.unpack_from("<II", raw, directory + 32)
    return {
        "SecurityDirectoryOffset": location,
        "SecurityDirectoryBytes": size,
        "EmbeddedCertificateTablePresent": bool(location or size),
        "AuthenticodeTrustChecked": False,
    }


def pe_identity(raw):
    # cert_directory validates the common DOS/PE/header bounds first.
    cert_directory(raw)
    offset = struct.unpack_from("<I", raw, 60)[0]
    optional = offset + 24
    return {
        "machine": struct.unpack_from("<H", raw, offset + 4)[0],
        "optional_magic": struct.unpack_from("<H", raw, optional)[0],
        "subsystem": struct.unpack_from("<H", raw, optional + 68)[0],
        "dll": bool(struct.unpack_from("<H", raw, offset + 22)[0] & 0x2000),
    }


def source_review(artifacts):
    sources = {name: read(artifacts / name) for name in SOURCE_NAMES}
    hashes = {name: digest(raw) for name, raw in sources.items()}
    need(set(SOURCE_PINS) == set(SOURCE_NAMES) and hashes == SOURCE_PINS, "reviewed source freeze mismatch")
    text = {name: raw.decode("utf-8-sig") for name, raw in sources.items()}
    probe, supervisor, runner = (text[name] for name in SOURCE_NAMES)
    fwpm = set(re.findall(r"\b(Fwpm[A-Za-z0-9_]+)\s*\(", probe + supervisor))
    need(fwpm == {"FwpmGetAppIdFromFileName0", "FwpmFreeMemory0"}, "only read-only WFP APIs allowed")
    forbidden = r"\b(?:FwpmEngine\w*|FwpmFilter\w*|FwpmTransaction\w*|WinVerifyTrust|Socket|TcpClient|HttpClient|WebClient|URLDownloadToFile)\b"
    need(not re.search(forbidden, probe + supervisor), "unexpected native/network operation")
    need(not re.search(r"(?im)^\s*(?:netsh|auditpol|Invoke-WebRequest|Invoke-RestMethod|Get-AuthenticodeSignature|Set-Net\w*|New-Net\w*)\b", runner), "unexpected PowerShell system/network operation")
    need('Console.ReadLine()=="GO "+nonce' in probe, "probe handshake guard")
    need(supervisor.index("AssignProcessToJobObject(job,process.Handle)") < supervisor.index('process.StandardInput.WriteLine("GO "+nonce)'), "assign before GO")
    need("IsProcessInJob(process.Handle,job,out member)" in supervisor and "LimitFlags=0x2000" in supervisor, "exact private job and kill-on-close")
    need("TotalProcesses" in supervisor and "ActiveProcessesZero" in supervisor and "CloseHandle(job)" in supervisor, "job accounting and close")
    need("$ownedRun=$false" in runner and "$ownedRun=$true" in runner, "runner ownership marker")
    need(re.search(r"if\s*\(\$ownedRun\s+-and\s+\(Test-Path\s+-LiteralPath\s+\$runtime\)\)", runner), "cleanup must require newly owned run")
    need("FileShare.Read" in probe and "MaximumBlobBytes = 8192" in probe, "file pin and native blob bound")
    need("SignatureTrustValidated=$false" in runner, "signature scope limit")
    need("/target:winexe" in runner and 'result.JobAtGo=ReadMembers(job,process,image);' in supervisor, "GUI probe target and GO membership snapshot")
    need('QueryFullProcessImageNameW(ownedProcess.Handle,0,image,ref length)' in supervisor and 'assigned==count && count==1' in supervisor and 'item.Pid==ownedProcess.Id' in supervisor, "held-handle initial identity guard")
    return sources, hashes


def plan():
    return {
        "R01": {"mode": "--self", "image": "A", "query": "A", "own_version": "V1", "target_version": "V1", "count": 1},
        "R02": {"mode": "--self", "image": "B", "query": "B", "own_version": "V1", "target_version": "V1", "count": 1},
        "R03": {"mode": "--query", "image": "A", "query": "B", "own_version": "V1", "target_version": "V1", "count": 1},
        "R04": {"mode": "--child", "image": "A", "query": "A", "own_version": "V1", "target_version": "V1", "count": 2, "child_version": "V1"},
        "R05": {"mode": "--self", "image": "B", "query": "B", "own_version": "V2", "target_version": "V2", "count": 1},
        "R06": {"mode": "--query", "image": "A", "query": "B", "own_version": "V1", "target_version": "V2", "count": 1},
        "R07": {"mode": "--child", "image": "A", "query": "A", "own_version": "V1", "target_version": "V1", "count": 2, "child_version": "V2"},
    }


def outer_review(evidence, nonce, root, hashes, result, first_event, last_event):
    outer = evidence.parent
    names = ("outer-host-before.json", "outer-host-after.json", "outer-host-comparison.json",
             "outer-execution.json", "execution-package.json", "runner.stdout.txt", "runner.stderr.txt")
    raw = {name: read(outer / name) for name in names}
    before, after = (parse(raw[name]) for name in names[:2])
    comparison = parse(raw["outer-host-comparison.json"])
    execution = parse(raw["outer-execution.json"])
    package = parse(raw["execution-package.json"])
    for snapshot in (before, after):
        need(snapshot["schema"] == "CNG_A706_HOST_NETWORK_V1", "outer host schema")
        need(snapshot["windows"]["Schema"] == "CNG_A706_WINDOWS_NETWORK_V1", "Windows network schema")
        need(set(snapshot["windows"]) == {"Schema", "Adapters", "Addresses", "Routes", "Dns", "HostsSha256"}, "Windows selected field set")
        for field in ("Adapters", "Addresses", "Routes", "Dns"):
            need(isinstance(snapshot["windows"][field], list) and snapshot["windows"][field], "Windows network inventory " + field)
        need(set(snapshot["wsl"]) == {"addresses", "routes4", "routes6", "rules4", "rules6", "hosts_sha256", "resolv_sha256"}, "WSL selected field set")
        for value in (snapshot["windows"]["HostsSha256"], snapshot["wsl"]["hosts_sha256"], snapshot["wsl"]["resolv_sha256"]):
            need(re.fullmatch(r"[0-9a-f]{64}", value) is not None, "host file hash")
        for adapter in snapshot["windows"]["Adapters"]:
            need(set(adapter) == {"Index", "Name", "InterfaceGuid", "Status", "MacAddress"}, "Windows selected adapter fields")
    need(before["windows"] == after["windows"], "outer Windows selected configuration changed")
    need(before["wsl"] == after["wsl"], "outer WSL selected configuration changed")
    need(comparison["windows_equal"] is True and comparison["wsl_equal"] is True and comparison["source_pins_equal"] is True and comparison["runtime_absent"] is True, "outer comparison consistency")
    need(package["source_sha256"] == {**hashes, **ANCILLARY_PACKAGE_PINS}, "outer execution source pins")
    package_root = package["package_windows"]
    need(re.fullmatch(r"C:\\CDKTemp\\CNG-A706-ReadOnly-Sources-[0-9]{8}-[0-9a-f]{32}", package_root) is not None, "outer local source package")
    arguments = execution["arguments"]
    need(arguments[:6] == ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File"], "outer runner invocation")
    need(PureWindowsPath(arguments[6]) == PureWindowsPath(package_root) / "Run-ReadOnlyAppId.ps1", "outer runner path")
    need(arguments[7:] == ["-Nonce", nonce, "-ExpectedProbeSourceSha256", hashes["IdentityProbe.cs"],
                           "-ExpectedSupervisorSourceSha256", hashes["JobSupervisor.cs"],
                           "-ExpectedRunnerSha256", hashes["Run-ReadOnlyAppId.ps1"]], "outer runner arguments")
    need(execution["nonce"] == nonce and execution["windows_root"] == root and integer(execution["returncode"]) and execution["returncode"] == 0, "outer process exit binding")
    need(raw["runner.stderr.txt"] == b"" and parse(raw["runner.stdout.txt"]) == result, "outer raw runner result")
    need(stamp(before["utc"]) <= stamp(execution["started_utc"]) <= first_event <= last_event <= stamp(execution["finished_utc"]) <= stamp(after["utc"]), "outer timing envelope")
    return {
        "windows_selected_configuration_equal": True, "wsl_selected_configuration_equal": True,
        "not_collected_network_observations": ["windows.Adapters[].LinkSpeed"],
        "runtime_absent_outer_recorded": True,
        "evidence_hashes": {name: digest(content) for name, content in raw.items()},
    }


def review(evidence):
    evidence = Path(evidence)
    result = parse(read(evidence / "result.json"))
    need(result["Schema"] == "CNG_A706_READONLY_RESULT_V1", "result schema")
    nonce = result["Nonce"]
    need(re.fullmatch(r"[0-9a-f]{32}", nonce) is not None, "nonce")
    root = "C:\\CDKTemp\\CNG-A706-ReadOnly-" + nonce
    need(result["RunRoot"] == root, "owned Windows root")
    paths = {role: root + "\\runtime\\" + role + "\\probe.exe" for role in ("A", "B")}
    source_raw, hashes = source_review(evidence / "artifacts")
    binaries = {version: read(evidence / "artifacts" / ("identity-" + version + ".exe")) for version in ("V1", "V2")}
    binary_hashes = {version: digest(raw) for version, raw in binaries.items()}
    need(binary_hashes["V1"] != binary_hashes["V2"], "different generated content")
    certificates = {version: cert_directory(raw) for version, raw in binaries.items()}
    pe_images = {version: pe_identity(raw) for version, raw in binaries.items()}
    for value in pe_images.values():
        need(value["machine"] == 0x8664 and value["optional_magic"] == 0x20B and value["subsystem"] == 2 and value["dll"] is False, "generated x64 GUI executable PE")
    need(all(not value["EmbeddedCertificateTablePresent"] for value in certificates.values()), "generated PE has no embedded certificate table")
    template = source_raw["IdentityProbe.cs"].decode("utf-8-sig")
    need(template.count("__VERSION__") == 1, "version source template")
    for version in ("V1", "V2"):
        generated = template.replace("__VERSION__", version).replace("namespace CngA706 {", "namespace CngA706" + version + " {")
        need(read(evidence / "artifacts" / ("identity-" + version + ".cs")).decode("utf-8-sig") == generated, "exact generated version source")
    rows = [parse(line) for line in read(evidence / "events.jsonl").decode("utf-8-sig").splitlines()]
    need(rows and len(rows) <= 1000 and all(row["nonce"] == nonce for row in rows), "event actors and size")
    times = [stamp(row["utc"]) for row in rows]
    need(times == sorted(times), "monotonic recorded wall clock")
    by_type = {}
    for row in rows:
        by_type.setdefault(row["type"], []).append(row)
    need("failure" not in by_type, "native failure event")
    need(set(by_type) == {"scope", "build_source", "file_snapshot", "execution", "parsed_output", "child_output", "before_update", "after_update", "result"}, "fixed event type set")
    need(len(by_type["scope"]) == len(by_type["result"]) == len(by_type["before_update"]) == len(by_type["after_update"]) == 1, "unique lifecycle records")
    need(rows[0]["type"] == "scope" and rows[-1]["type"] == "result" and rows[-1]["data"] == result, "result/event consistency")
    scope = by_type["scope"][0]["data"]
    need(scope["RunRoot"] == root and scope["SourcePins"] == {"Probe": hashes["IdentityProbe.cs"], "Supervisor": hashes["JobSupervisor.cs"], "Runner": hashes["Run-ReadOnlyAppId.ps1"]}, "scope source pins")
    need(scope["WfpApis"] == ["FwpmGetAppIdFromFileName0", "FwpmFreeMemory0"], "WFP API scope")
    for field in ("WfpEngineOrRuleWrites", "NetworkCalls", "SignatureTrustChecked", "PolicyInheritanceValidated", "ProductionAuthorized"):
        need(scope[field] is False, "scope limit " + field)
    need(len(by_type["build_source"]) == 2 and len(by_type["execution"]) == len(by_type["parsed_output"]) == 7 and len(by_type["child_output"]) == 2, "complete fixed matrix")
    need([row["data"]["Version"] for row in by_type["build_source"]] == ["V1", "V2"], "fixed build-source order")
    for row in by_type["build_source"]:
        entry = row["data"]
        version = entry["Version"]
        need(version in binaries and entry["Path"] == root + "\\artifacts\\identity-" + version + ".cs" and entry["Sha256"] == digest(read(evidence / "artifacts" / ("identity-" + version + ".cs"))), "build-source binding")

    def file_snapshot(snapshot, version, path, label=None):
        certificate = snapshot["CertificateDirectory"]
        need(all(integer(certificate[name]) for name in ("SecurityDirectoryOffset", "SecurityDirectoryBytes")) and certificate["EmbeddedCertificateTablePresent"] is False and certificate["AuthenticodeTrustChecked"] is False, "PE certificate field types")
        need(snapshot["Path"] == path and integer(snapshot["Bytes"]) and snapshot["Bytes"] == len(binaries[version]) and snapshot["Sha256"] == binary_hashes[version] and certificate == certificates[version], "file snapshot byte/certificate binding")
        if label is not None:
            need(snapshot["Label"] == label, "file snapshot label")

    def query(row, own_version, own_role, target_version, target_role, pid, kind, started, finished):
        need(row["schema"] == "CNG_A706_APPID_ROW_V1" and row["kind"] == kind and row["nonce"] == nonce, "query schema/case")
        need(integer(row["pid"]) and row["pid"] == pid and pid > 0 and row["version"] == own_version, "query process/version")
        need(row["image"] == paths[own_role] and row["image_sha256"] == binary_hashes[own_version] and row["query_path"] == paths[target_role], "actual image/query binding")
        need(integer(row["query_file_bytes"]) and row["query_file_bytes"] == len(binaries[target_version]) and row["query_file_sha256"] == binary_hashes[target_version] and integer(row["api_status"]) and row["api_status"] == 0, "query file/API status")
        need(re.fullmatch(r"[0-9a-f]+", row["appid_hex"]) is not None, "canonical native blob hex")
        raw = bytes.fromhex(row["appid_hex"])
        need(integer(row["appid_bytes"]) and len(raw) == row["appid_bytes"] and 2 <= len(raw) <= 8192 and len(raw) % 2 == 0, "native blob bounds")
        need(raw.endswith(b"\0\0") and digest(raw) == row["appid_sha256"], "native blob bytes/hash")
        decoded = raw[:-2].decode("utf-16-le", errors="strict")
        need("\0" not in decoded and decoded == row["appid_utf16"], "native blob UTF16")
        need(decoded.lower().startswith("\\device\\") and decoded.lower().endswith(paths[target_role][2:].lower()), "native blob identifies exact path")
        need(started <= stamp(row["utc"]) <= finished, "query within execution")
        return raw

    executions = by_type["execution"]
    need([entry["data"]["Case"] for entry in executions] == list(plan()), "execution fixed order")
    observations = {}
    expected_parsed = {}
    expected_child = {}
    process_instances = []
    for entry, (case, fixed) in zip(executions, plan().items()):
        value = entry["data"]
        image = paths[fixed["image"]]
        args = [fixed["mode"], nonce, root]
        if fixed["mode"] in ("--query", "--child"):
            args.append(paths["B"])
        need(value["Image"] == image and value["Arguments"] == args, "execution command binding " + case)
        file_snapshot(value["Before"], fixed["own_version"], image, case + "-before")
        file_snapshot(value["After"], fixed["own_version"], image, case + "-after")
        supervisor = value["Supervisor"]
        for field in ("JobAssigned", "ExactJobMembership", "JobClosed", "ParentExited", "ActiveProcessesZero"):
            need(supervisor[field] is True, "native lifecycle " + field)
        need(all(integer(supervisor[name]) for name in ("ActiveProcesses", "TotalProcesses", "ExitCode")), "native job field types")
        need(supervisor["ForcedTermination"] is False and supervisor["ActiveProcesses"] == 0 and supervisor["TotalProcesses"] == fixed["count"] and supervisor["ExitCode"] == 0 and supervisor["Error"] is None, "native job completion")
        pid = supervisor["Pid"]
        need(integer(pid) and pid > 0, "supervisor process PID")
        started, finished = stamp(supervisor["StartedUtc"]), stamp(supervisor["FinishedUtc"])
        process_instances.append((pid, started, finished))
        need(times[0] <= started <= finished <= stamp(entry["utc"]), "supervisor timing")
        at_go = supervisor["JobAtGo"]
        need(isinstance(at_go, list) and len(at_go) == 1, "one exact Job member at GO")
        member = at_go[0]
        need(integer(member["Pid"]) and member["Pid"] == pid and member["Image"] == image and member["ReadError"] is None and started <= stamp(member["StartedUtc"]) <= finished, "GO process identity/readback")
        stdout = read(evidence / (case + ".stdout.txt"))
        stderr = read(evidence / (case + ".stderr.txt"))
        need(stderr == b"" and supervisor["Stdout"] == stdout.decode("utf-8-sig") and supervisor["Stderr"] == "", "raw process streams")
        need(value["StdoutSha256"] == digest(stdout) and value["StderrSha256"] == digest(stderr) and value["StdoutPath"] == root + "\\" + case + ".stdout.txt" and value["StderrPath"] == root + "\\" + case + ".stderr.txt", "stream file hashes")
        output = [parse(line) for line in stdout.decode("utf-8-sig").splitlines()]
        need(len(output) == (3 if fixed["mode"] == "--child" else 1), "raw output count")
        own = output[0]
        need(stamp(member["StartedUtc"]) <= stamp(own["utc"]), "GO member starts before query")
        kind = "PARENT_SELF" if fixed["mode"] == "--child" else "QUERY" if fixed["mode"] == "--query" else "SELF"
        query(own, fixed["own_version"], fixed["image"], fixed["target_version"], fixed["query"], pid, kind, started, finished)
        expected_parsed[case] = output
        observations[case] = own
        if fixed["mode"] == "--child":
            child_start, child_result = output[1:]
            need(child_start["schema"] == "CNG_A706_CHILD_START_V1" and child_result["schema"] == "CNG_A706_CHILD_RESULT_V1" and child_start["nonce"] == child_result["nonce"] == nonce, "child raw schemas")
            child_pid = child_start["child_pid"]
            need(integer(child_pid) and child_pid > 0 and child_pid != pid and child_result["child_pid"] == child_pid and child_start["parent_pid"] == child_result["parent_pid"] == pid and child_start["child_path"] == paths["B"] and integer(child_result["exit"]) and child_result["exit"] == 0, "child process link")
            child_raw = base64.b64decode(child_result["stdout_base64"], validate=True)
            child_error = base64.b64decode(child_result["stderr_base64"], validate=True)
            need(child_error == b"", "child raw stderr")
            child_lines = child_raw.decode("utf-8-sig").splitlines()
            need(len(child_lines) == 1, "one child output")
            child = parse(child_lines[0])
            query(child, fixed["child_version"], "B", fixed["child_version"], "B", child_pid, "SELF", started, finished)
            need(stamp(own["utc"]) <= stamp(child_start["child_started_utc"]) <= stamp(child["utc"]), "parent/child time order")
            process_instances.append((child_pid, stamp(child_start["child_started_utc"]), finished))
            expected_child[case] = {"Case": case, "ParentPid": pid, "ChildPid": child_pid, "RawStdoutBase64": child_result["stdout_base64"], "Row": child}
            observations[case + "-child"] = child
    need(len(process_instances) == 9 and len({(pid, started) for pid, started, _ in process_instances}) == 9, "nine process instance records")
    # A PID may legitimately be reused after its previous process exits, but not
    # for two simultaneously live parent/child or supervised processes.
    for index, (pid, started, finished) in enumerate(process_instances):
        for other_pid, other_started, other_finished in process_instances[index + 1:]:
            if pid == other_pid:
                need(finished < other_started or other_finished < started, "overlapping PID reuse")
    need({entry["data"]["Case"]: entry["data"]["Rows"] for entry in by_type["parsed_output"]} == expected_parsed, "parsed/raw output correspondence")
    need({entry["data"]["Case"]: entry["data"] for entry in by_type["child_output"]} == expected_child, "nested child/raw output correspondence")
    file_snapshot(by_type["before_update"][0]["data"], "V1", paths["B"], "B-before-update")
    file_snapshot(by_type["after_update"][0]["data"], "V2", paths["B"], "B-after-update")
    expected_snapshots = [
        ("build-" + version, version, root + "\\artifacts\\identity-" + version + ".exe")
        for version in ("V1", "V2")
    ]
    expected_types = ["scope", "build_source", "file_snapshot", "build_source", "file_snapshot"]
    for case, fixed in plan().items():
        if case == "R05":
            expected_snapshots.extend([
                ("B-before-update", "V1", paths["B"]),
                ("B-after-update", "V2", paths["B"]),
            ])
            expected_types.extend(["file_snapshot", "before_update", "file_snapshot", "after_update"])
        expected_snapshots.extend([
            (case + "-before", fixed["own_version"], paths[fixed["image"]]),
            (case + "-after", fixed["own_version"], paths[fixed["image"]]),
        ])
        expected_types.extend(["file_snapshot", "file_snapshot", "execution"])
        if fixed["mode"] == "--child":
            expected_types.append("child_output")
        expected_types.append("parsed_output")
    expected_types.append("result")
    need([row["type"] for row in rows] == expected_types, "exact event phase sequence")
    snapshots = by_type["file_snapshot"]
    need(len(snapshots) == len(expected_snapshots) == 18, "complete file snapshot inventory")
    for item, (label, version, path) in zip(snapshots, expected_snapshots):
        file_snapshot(item["data"], version, path, label)
    need(stamp(executions[3]["utc"]) < stamp(by_type["before_update"][0]["utc"]) <= stamp(by_type["after_update"][0]["utc"]) < stamp(executions[4]["utc"]), "update phase order")
    appids = {case: row["appid_hex"] for case, row in observations.items()}
    need(appids["R01"] == appids["R04"] == appids["R07"], "stable A path across parents")
    need(appids["R02"] == appids["R03"] == appids["R04-child"], "B query/self consistency before update")
    need(appids["R05"] == appids["R06"] == appids["R07-child"], "B query/self consistency after update")
    semantics = {
        "SameBytesDifferentPaths_AppIdEqual": appids["R01"] == appids["R02"],
        "SamePathAfterUpdate_BytesChanged": binary_hashes["V1"] != binary_hashes["V2"],
        "SamePathAfterUpdate_AppIdEqual": appids["R02"] == appids["R05"],
        "QueryMatchesSelfBeforeUpdate": appids["R03"] == appids["R02"],
        "QueryMatchesSelfAfterUpdate": appids["R06"] == appids["R05"],
        "Note": "Measured comparisons only; no WFP policy inheritance or signature trust assertion",
    }
    need(result["Semantics"] == semantics, "derived semantics disagree with result")
    need(integer(result["Executions"]) and integer(result["NativeAppIdQueries"]) and result["Executions"] == 7 and result["NativeAppIdQueries"] == 9 and result["PrimaryError"] is None and result["RuntimeRemoved"] is True, "recorded lifecycle consistency")
    need(not (evidence / "runtime").exists(), "archived runtime must be absent")
    for field in ("WfpEngineOpenCount", "WfpChangeCount", "NetworkOperationCount"):
        need(integer(result[field]) and result[field] == 0, "operation scope consistency")
    for field in ("ProductionAuthorized", "ActualWfpPolicyValidated", "SignatureTrustValidated"):
        need(result[field] is False, "verification boundary")
    outer = outer_review(evidence, nonce, root, hashes, result, times[0], times[-1])
    return {
        "schema": "CNG_A706_READONLY_REPLAY_V1", "verified": True, "nonce": nonce,
        "scope": "recorded Windows AppID metadata for fictional files and bounded local processes only",
        "counts": {"executions": 7, "native_appid_queries": 9, "child_launches": 2, "process_instances": 9},
        "source_hashes": hashes, "binary_hashes": binary_hashes, "semantics": semantics,
        "pe_images": pe_images,
        "appid_by_case": {case: row["appid_sha256"] for case, row in observations.items()},
        "embedded_certificate_table_present": False, "signature_trust_verified": False,
        "actual_wfp_policy_verified": False, "production_authorized": False,
        "runtime_removed_recorded": True,
        "outer_host": outer,
        "evidence_hashes": {name: digest(read(evidence / name)) for name in [
            "events.jsonl", "result.json",
            *[case + suffix for case in plan() for suffix in (".stdout.txt", ".stderr.txt")],
        ]},
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(review(args.evidence), indent=2, sort_keys=True))

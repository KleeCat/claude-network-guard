"""Bounded data fixtures only; C++ cross-checks never create Windows sockets."""
import base64
import copy
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import a750p0_udp_tail_review as r

NONCE = "0123456789abcdef0123456789abcdef"


def packet(index=4, error=0, cleanup=0):
    endpoint = (index % 10) // 2
    udp = endpoint in (2, 4)
    ipv6 = endpoint in (3, 4)
    identity = "TARGET" if index % 2 == 0 else "NONTARGET"
    attempted = {"STARTUP", "SOCKET", "CONNECT", "LOCAL_NAME", "SOCKET_CLOSE", "WSA_CLEANUP"}
    attempted.add("RECEIVE_TIMEOUT" if udp else "NONBLOCKING")
    if ipv6:
        attempted.add("IPV6_ONLY")
    if udp:
        attempted |= {"SEND", "RECV"}
    kind, stage, source = ("API_ERROR", "RECV" if udp else "CONNECT", "WSA_LAST_ERROR") if error else ("SUCCESS", "NONE", "NONE")
    complete = int(cleanup == 0)
    exit_code = 3 if cleanup else 1 if error else 0
    lines = [f"CNG_PROBE_DIAGNOSTICS=V2 identity={identity}", "endpoint=" + r.ENDPOINTS[endpoint],
             f"result={kind} stage={stage} wsa_error={error} error_source={source} exit_code={exit_code}", "socket_raw=0000000000000080",
             f"local_family={6 if ipv6 else 4} local_address={'::1' if ipv6 else '127.0.0.1'} local_port={49000+index} local_scope=0",
             f"so_error=0 ack_match={int(udp and not error)} elapsed_ms=3020 diagnostic_complete={complete}"]
    for name in r.STAGES:
        ret, wsa, elapsed = 0, 0, 0
        if name == "SEND" and udp:
            ret = 16
        if name == "RECV" and udp:
            ret, wsa, elapsed = (-1, error, 3015) if error else (15, 0, 0)
        if name == "CONNECT" and error and not udp:
            ret, wsa = -1, error
        if name == "SOCKET_CLOSE" and cleanup:
            ret, wsa = -1, cleanup
        lines.append(f"stage={name} attempted={int(name in attempted)} return={ret} wsa_error={wsa} elapsed_ms={elapsed}")
    return ("\n".join(lines) + "\nattribution_proved=0 production_authorized=0\n").encode("ascii")


def tail(index=4, value=10013, api=0, error=0, optlen=4, packet_raw=None):
    nested = packet(index, 10060 if index in (14,18) else 0) if packet_raw is None else packet_raw
    p, _, nested = r.parse_packet(nested)
    created = 1000000 + index * 100000
    values = {"schema": "CNG_UDP_TAIL_V1", "execution_nonce": NONCE, "process_id": 1000 + index,
              "process_created_filetime": created, "identity": p["identity"], "endpoint": r.ENDPOINTS[p["endpoint"]], "socket_raw": "0000000000000080",
              "canonical_packet_lf_bytes": len(nested), "canonical_packet_lf_hex": nested.hex().upper(),
              "exchange_attempted": 1, "exchange_started_tick": 100, "exchange_finished_tick": 3115,
              "exchange_started_filetime": created + 100, "exchange_finished_filetime": created + 200,
              "tail_attempted": 1, "tail_query_count": 1, "tail_api_return": api, "tail_api_wsa_error": error,
              "tail_value_initial": -2147483647, "tail_value_raw": value, "tail_optlen_input": 4, "tail_optlen_output": optlen,
              "tail_value_available": int(api == 0 and optlen == 4), "tail_started_tick": 3115, "tail_finished_tick": 3116,
              "tail_started_filetime": created + 201, "tail_finished_filetime": created + 202,
              "close_reached": 1, "close_before_tick": 3117, "close_before_filetime": created + 203,
              "strict_verdict_changed": 0, "production_authorized": 0}
    return ("\n".join(key + "=" + str(values[key]) for key in r.TAIL_FIELDS) + "\n").encode("ascii")


def replace(raw, key, value):
    lines = raw.decode("ascii").splitlines()
    return ("\n".join(key + "=" + str(value) if line.startswith(key + "=") else line for line in lines) + "\n").encode("ascii")


def raw_row(name, raw, tail_row=False):
    result = {"Name": name, "State": "Captured", "ObservedBytes": len(raw), "CapturedBytes": len(raw), "CapturedSha256": r.digest(raw), "ContentBase64": base64.b64encode(raw).decode(), "Partial": False, "Truncated": False, "Error": None}
    if not tail_row:
        result["ObservedBytesAfter"] = len(raw)
    return result


def command(exit_code=2):
    return {"Started": True, "ProcessId": 900, "CreationFileTime": 100, "ExitCode": exit_code,
            "TimedOut": False, "ContainmentVerified": True, "PrimaryError": None, "CleanupErrors": [], "ResidualProcesses": None}


def safety_text(strict_all=False):
    result = f"A750P0_DIAGNOSTIC_V4_PRIMARY={0 if strict_all else 4} CLEANUP_FLAGS=0 observation_safety_flags=0 active_attempted=1 final_observer_attempted=1 recovery_admissible=1 active_elapsed_verified=1\n"
    for phase in range(3):
        matched = phase != 1 or strict_all
        primary = "" if matched else "A750P0_OBSERVATION_BEHAVIOR_MISMATCH"
        result += f"A750P0_DIAGNOSTIC_V4_PHASE={phase} count=10 completed={int(matched)} observations_complete=1 worker_error=0 supervisor_error=0 cleanup_error=0 close_attempted={int(phase==1)} close_completed={int(phase==1)} close_error=0 transaction_abort_error=0 primary={primary} observation_stop_label_hex=\n"
    result += f"A750P0_DIAGNOSTIC_V4_BEHAVIOR_MATRIX_MATCHED={int(strict_all)}\n"
    return result.encode()


def native_stdout(strict_all=False):
    rows = []
    for index in range(30):
        error = 10060 if index in (14,18) and not strict_all else 10013 if index in (12,14,16,18) else 0
        raw = packet(index, error).replace(b"\n", b"\r\n")
        created = 1000000 + index * 100000
        exit_code = 1 if error else 0
        rows.append(f"A750P0_DIAGNOSTIC_V4_PROBE phase={index//10} invocation={index} pid={1000+index} creation_filetime={created} started_filetime={created+10} finished_filetime={created+1000} exit={exit_code} output_bytes={len(raw)} output_length_valid=1 output_complete=1 output_truncated=0 output_partial=0 process_timed_out=0 primary_error=0 cleanup_error=0 primary_label_hex= output_hex={raw.hex().upper()}\n")
    return safety_text(strict_all) + "".join(rows).encode("ascii")


def result_fixture(strict_all=False):
    stdout = native_stdout(strict_all)
    raw = {"Schema": "CNG_A750P0_DIAGNOSTIC_V4_INLINE_TEXT_V1", "RequestSha256": "A"*64, "OperationNonce": NONCE,
           "PerFileLimitBytes": 2097152, "TotalLimitBytes": 4194304, "TotalCapturedBytes": len(stdout),
           "Files": [raw_row("candidate.stdout.txt", stdout), raw_row("candidate.stderr.txt", b"")], "Complete": True}
    native_defaults = {key: None for key in r.NATIVE_RESULT_KEYS}
    native = {"Schema": "CNG_A750P0_DIAGNOSTIC_V4_GUEST_OPERATION_RESULT_V1", "Mode": "Execute", "ExecutionNonce": NONCE,
              "RequiresExactVmEmergencyOff": False, "ProductionAuthorized": False, "AuditPolicyChanged": False,
              "PostGuestGuardPassed": True, "PrimaryError": None, "CleanupErrors": [], "Command": command(),
              "WfpAttributionProved":False, "HardDeadlineProved":False, "AutomaticRetryCount":0,
              "BuildOnlyCompleted":False, "ExecutionRequested":True, "ExecutionCommandStarted":True,
              "Classification": "DIAGNOSTIC_FAILED_CONTAINED", "RawTextEvidence": raw, "RequestSha256": "A"*64}
    native_defaults.update(native);native=native_defaults
    native["Artifacts"]=[]
    tails = []
    projections = []
    for index in r.UDP_INVOCATIONS:
        nested = packet(index, 10013 if strict_all and index in (14,18) else 10060 if index in (14,18) else 0)
        data = tail(index, packet_raw=nested)
        name=f"udp-tail-{1000+index}-{1000000+index*100000}.txt"
        tails.append(raw_row(name, data, True))
        t,p,a,nested=r.parse_tail(data)
        packet_raw=nested.replace(b"\n",b"\r\n")
        projections.append({"Name":name,"ProcessId":str(1000+index),"ProcessCreatedFileTime":str(1000000+index*100000),"Identity":t["identity"],"Endpoint":t["endpoint"],"CanonicalPacketLfBytes":len(nested),"CanonicalPacketLfSha256":r.digest(nested),"RawPacketCapturedBytes":len(packet_raw),"RawPacketCapturedSha256":r.digest(packet_raw)})
    tails.sort(key=lambda row: row["Name"])
    projections.sort(key=lambda row: row["Name"])
    result = {key: None for key in r.COMMON_RESULT_KEYS}
    result.update({"Schema": r.RESULT_SCHEMA, "Mode": "Execute", "ExecutionNonce": NONCE, "AuditPolicyChanged": False,
                   "ProductionAuthorized": False, "StrictVerdictChanged": False, "AutomaticRetryCount": 0,
                   "RequiresExactVmEmergencyOff": False, "PostGuestGuardPassed": True, "TailRawCaptureComplete": True,
                   "TailCaptureComplete": False, "TailAssociationComplete": False, "TailValuesAvailable": None,
                   "ToolsBuildOnlyCompleted":False, "BuildOnlyCompleted":False,
                   "NeedsOfflineReview": True, "ExecutionRequested":True, "ExecutionCommandStarted":True, "ToolExecutionCount":None, "Native": native, "Command": copy.deepcopy(native["Command"]),
                   "PrimaryError": None, "CleanupErrors": [], "Classification": native["Classification"], "RawTextEvidence":copy.deepcopy(native["RawTextEvidence"]), "Artifacts":[], "TailPacketEvidence":projections,
                   "ResultFileIdentity": {"Role":"PersistedResult","Kind":"Evidence","Path":r"C:\Users\Kleecat\AppData\Local\result.json","Bytes":120,"Sha256":"F"*64},
                   "TailRawEvidence": {"Schema":"CNG_A750P0_UDP_TAIL_INLINE_RAW_V1", "ExecutionNonce":NONCE, "PerFileLimitBytes":12288,
                                       "TotalLimitBytes":147456, "TotalCapturedBytes":sum(row["CapturedBytes"] for row in tails), "Files":tails,
                                       "Complete":True, "ReadAttempted":True, "Error":None, "PacketEvidence":copy.deepcopy(projections)}})
    return result


class PacketTests(unittest.TestCase):
    def test_lf_and_crlf_canonical_but_different_raw_hashes(self):
        raw = packet()
        p, a, canonical = r.parse_packet(raw.replace(b"\n",b"\r\n"))
        self.assertEqual(canonical, raw)
        self.assertEqual(a["exit_code"], 0)
        self.assertEqual(p["endpoint"], 2)
        self.assertNotEqual(r.digest(raw), r.digest(raw.replace(b"\n",b"\r\n")))

    def test_packet_invalid_shapes_do_not_normalize_into_acceptance(self):
        raw = packet(14,10060)
        variants = [raw.replace(b"\n",b"\r"), raw[:-1], b"\xef\xbb\xbf"+raw, raw+b"\n", raw.replace(b"local_scope=0",b"local_scope=1"),
                    raw.replace(b"return=16",b"return=016"), raw.replace(b"stage=SO_ERROR attempted=0",b"stage=SO_ERROR attempted=1"),
                    raw.replace(b"elapsed_ms=3020",b"elapsed_ms=3014"), raw.replace(b"recv",b"RECV"),
                    raw.replace(b"ack_match=0",b"ack_match=1"), raw.replace(b"local_port=49014",b"local_port=0"),
                    raw.replace(b"return=-1 wsa_error=10060",b"return=-1 wsa_error=0")]
        for changed in variants:
            if changed == raw:
                continue
            with self.subTest(changed=changed[:100]), self.assertRaises(ValueError):
                r.parse_packet(changed)

    def test_cleanup_failure_stays_exit3(self):
        _, a, _ = r.parse_packet(packet(14,10060,10013))
        self.assertEqual(a["wsa_error"],10060)
        self.assertFalse(a["diagnostics_complete"])
        self.assertEqual(a["exit_code"],3)

    def test_original_30_strict_plan_has_synthetic_28_and_two_udp_failures(self):
        rows = r.parse_native_records(native_stdout())
        self.assertEqual(sum(row["strict_matched"] for row in rows.values()),28)
        self.assertEqual([i for i,row in rows.items() if not row["strict_matched"]],[14,18])


class TailTests(unittest.TestCase):
    def test_option10013_does_not_cover_recv10060(self):
        t,p,a,_ = r.parse_tail(tail(14))
        report = r.assess_tail(t,p,a)
        self.assertTrue(report["capture_complete"])
        self.assertEqual(report["socket_option_value"],10013)
        self.assertEqual(report["original_primary"]["wsa_error"],10060)
        self.assertFalse(report["original_primary"]["expected_block"])
        self.assertFalse(p["stages"]["SO_ERROR"]["attempted"])

    def test_measured_zero_vs_failed_api10013_and_unattempted_default(self):
        for wire, available, value in ((tail(value=0),True,0),(tail(value=-2147483647,api=-1,error=10013),False,None)):
            t,p,a,_ = r.parse_tail(wire)
            report = r.assess_tail(t,p,a)
            self.assertTrue(report["capture_complete"])
            self.assertIs(report["value_available"],available)
            self.assertEqual(report["socket_option_value"],value)
        wire = tail(value=-2147483647)
        for key in ("tail_attempted","tail_query_count","tail_value_available","tail_started_tick","tail_finished_tick","tail_started_filetime","tail_finished_filetime"):
            wire = replace(wire,key,0)
        t,p,a,_ = r.parse_tail(wire)
        self.assertFalse(r.assess_tail(t,p,a)["capture_complete"])
        self.assertFalse(r.assess_tail(t,p,a)["value_available"])

    def test_raw_value_anomalies_retained_and_not_valid(self):
        for value in (-2147483647,-1,65536,2147483647):
            t,p,a,_ = r.parse_tail(tail(value=value))
            report = r.assess_tail(t,p,a)
            self.assertTrue(report["capture_complete"])
            self.assertTrue(report["value_available"])
            self.assertFalse(report["value_valid"])
            self.assertEqual(report["raw_value"],value)

    def test_option_shape_clock_and_count_anomalies_incomplete(self):
        for key,value in (("tail_optlen_input",3),("tail_optlen_output",3),("tail_query_count",2),("tail_api_wsa_error",10013),
                          ("tail_api_return",1),("tail_started_tick",1),("tail_started_filetime",1),("close_before_tick",99999),
                          ("tail_value_available",0),("tail_value_initial",0),("exchange_attempted",0),("close_reached",0)):
            t,p,a,_ = r.parse_tail(replace(tail(),key,value))
            self.assertFalse(r.assess_tail(t,p,a)["capture_complete"],(key,value))

    def test_schema_and_nested_bytes_are_exact(self):
        wire = tail()
        variants = [wire+b"x=1\n", wire[:-1], wire.replace(b"\n",b"\r\n"), wire.replace(b"process_id=1004",b"process_id=01004"),
                    replace(wire,"execution_nonce",NONCE.upper()), replace(wire,"tail_api_return","-0"),
                    replace(wire,"strict_verdict_changed",1),replace(wire,"identity","NONTARGET"),replace(wire,"socket_raw","0000000000000081"),
                    replace(wire,"canonical_packet_lf_hex",packet().replace(b"\n",b"\r\n").hex().upper()),
                    wire.replace(b"tail_attempted=1\n",b"tail_attempted=1\ntail_attempted=1\n")]
        for changed in variants:
            with self.subTest(changed=changed[:90]),self.assertRaises(ValueError):
                r.parse_tail(changed)


class NativeEnvelopeTests(unittest.TestCase):
    def test_both_native_modes_reject_extra_fields_and_unsafe_claims(self):
        for mode in ("BuildOnly", "Execute"):
            native = result_fixture()["Native"]
            native.update({"Mode":mode, "BuildOnlyCompleted":mode == "BuildOnly", "ExecutionRequested":mode == "Execute", "ExecutionCommandStarted":mode == "Execute"})
            r.validate_native_envelope(native, mode)
            changes = [("UnexpectedNativeField", "extra"), ("Schema", "old"), ("Mode", "ToolsBuildOnly"),
                       ("ProductionAuthorized", True), ("WfpAttributionProved", True), ("HardDeadlineProved", True),
                       ("RequiresExactVmEmergencyOff", True), ("AuditPolicyChanged", True), ("PostGuestGuardPassed", False),
                       ("AutomaticRetryCount", 1), ("AutomaticRetryCount", False), ("PrimaryError", "failed"), ("CleanupErrors", ["failed"])]
            changes += [(key, not native[key]) for key in ("BuildOnlyCompleted", "ExecutionRequested", "ExecutionCommandStarted")]
            changes += [(key, int(native[key])) for key in ("BuildOnlyCompleted", "ExecutionRequested", "ExecutionCommandStarted")]
            for key, value in changes:
                changed = copy.deepcopy(native);changed[key] = value
                with self.subTest(mode=mode, key=key, value=value), self.assertRaises(ValueError):
                    r.validate_native_envelope(changed, mode)
            del native["HardDeadlineProved"]
            with self.assertRaisesRegex(ValueError,"NATIVE_RESULT_SHAPE"):
                r.validate_native_envelope(native, mode)


class CaptureTests(unittest.TestCase):
    def test_native_claims_and_operation_flags_are_checked_in_capture(self):
        changes = [("HardDeadlineProved",True), ("WfpAttributionProved",True), ("AutomaticRetryCount",1),
                   ("AutomaticRetryCount",False), ("ExecutionRequested",False), ("ExecutionCommandStarted",False), ("BuildOnlyCompleted",True)]
        for key,value in changes:
            result=result_fixture();result["Native"][key]=value
            with self.subTest(key=key),self.assertRaisesRegex(ValueError,"NATIVE_"):
                r.verify_capture_bytes(r.canonical(result),NONCE)
        for key in ("ToolsBuildOnlyCompleted","BuildOnlyCompleted"):
            result=result_fixture();result[key]=True
            with self.subTest(key=key),self.assertRaisesRegex(ValueError,"EXECUTE_BUILD_FLAGS"):
                r.verify_capture_bytes(r.canonical(result),NONCE)

    def test_behavior_exit_cannot_claim_success_for_two_retained_udp_failures(self):
        result=result_fixture();result["Native"]["Command"]["ExitCode"]=3
        result["Native"]["Classification"]="BEHAVIOR_MATCHED_INCONCLUSIVE"
        result["Command"]=copy.deepcopy(result["Native"]["Command"]);result["Classification"]=result["Native"]["Classification"]
        with self.assertRaisesRegex(ValueError,"NATIVE_EXIT_BEHAVIOR"):
            r.verify_capture_bytes(r.canonical(result),NONCE)
        result=result_fixture(strict_all=True)
        for exit_code,classification in ((3,"BEHAVIOR_MATCHED_INCONCLUSIVE"),(2,"DIAGNOSTIC_FAILED_CONTAINED")):
            result["Native"]["Command"]["ExitCode"]=exit_code;result["Native"]["Classification"]=classification
            result["Command"]=copy.deepcopy(result["Native"]["Command"]);result["Classification"]=classification
            report=r.verify_capture_bytes(r.canonical(result),NONCE)
            self.assertEqual(report["original_strict_matched"],30)
            self.assertEqual(report["native_exit"],exit_code)

    def test_rehashed_phase_and_behavior_summaries_must_match_original_records(self):
        changes = [(b"count=10 completed=0",b"count=10 completed=1","NATIVE_PHASE_BEHAVIOR"),
                   (b"primary=A750P0_OBSERVATION_BEHAVIOR_MISMATCH",b"primary=","NATIVE_PHASE_BEHAVIOR"),
                   (b"A750P0_DIAGNOSTIC_V4_PRIMARY=4",b"A750P0_DIAGNOSTIC_V4_PRIMARY=0","NATIVE_PRIMARY_BEHAVIOR"),
                   (b"A750P0_DIAGNOSTIC_V4_PRIMARY=4",b"A750P0_DIAGNOSTIC_V4_PRIMARY=999","NATIVE_PRIMARY_BEHAVIOR"),
                   (b"MATRIX_MATCHED=0",b"MATRIX_MATCHED=1","NATIVE_BEHAVIOR_SUMMARY"),
                   (b"A750P0_DIAGNOSTIC_V4_BEHAVIOR_MATRIX_MATCHED=0\n",b"","NATIVE_BEHAVIOR_SUMMARY"),
                   (b"MATRIX_MATCHED=0\n",b"MATRIX_MATCHED=0\nA750P0_DIAGNOSTIC_V4_BEHAVIOR_MATRIX_MATCHED=0\n","NATIVE_BEHAVIOR_SUMMARY")]
        for before,after,label in changes:
            result=result_fixture();container=result["Native"]["RawTextEvidence"];row=container["Files"][0]
            raw=base64.b64decode(row["ContentBase64"]);changed=raw.replace(before,after,1)
            self.assertNotEqual(changed,raw)
            container["Files"][0]=raw_row(row["Name"],changed);container["TotalCapturedBytes"]+=len(changed)-len(raw)
            result["RawTextEvidence"]=copy.deepcopy(container)
            with self.subTest(label=label,before=before),self.assertRaisesRegex(ValueError,label):
                r.verify_capture_bytes(r.canonical(result),NONCE)

    def test_full_association_preserves_native_and_separate_raw_canonical_hash(self):
        result=result_fixture()
        raw=r.canonical(result)
        report=r.verify_capture_bytes(raw,NONCE)
        self.assertEqual(report["original_strict_matched"],28)
        self.assertEqual(report["original_strict_failed_invocations"],[14,18])
        self.assertEqual([row["invocation"] for row in report["tails"]],list(r.UDP_INVOCATIONS))
        self.assertEqual(report["original_native"],result["Native"])
        self.assertEqual(report["native_exit"],2)
        self.assertEqual(report["native_classification"],"DIAGNOSTIC_FAILED_CONTAINED")
        self.assertEqual(report["tail_values_valid"],12)
        self.assertNotEqual(report["host_return_sha256"],report["actual_guest_saved_identity"]["Sha256"])
        self.assertTrue(all(row["raw_packet_captured_sha256"] != row["canonical_packet_lf_sha256"] for row in report["tails"]))

    def test_outer_schema_types_and_native_containment_cannot_be_bool_upgraded(self):
        changes=[("ProductionAuthorized",True),("StrictVerdictChanged",True),("TailCaptureComplete",True),("TailRawCaptureComplete",1),("AutomaticRetryCount",False),
                 ("RequiresExactVmEmergencyOff",True),("PrimaryError","capture failed"),("TailValuesAvailable",12)]
        for key,value in changes:
            result=result_fixture();result[key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):r.verify_capture_bytes(r.canonical(result),NONCE)
        for key,value in (("ContainmentVerified",False),("TimedOut",True),("ResidualProcesses",{}),("ExitCode",True)):
            result=result_fixture();result["Native"]["Command"][key]=value;result["Command"]=copy.deepcopy(result["Native"]["Command"])
            with self.subTest(key=key),self.assertRaises(ValueError):r.verify_capture_bytes(r.canonical(result),NONCE)

    def test_exact12_no_extra_temps_duplicates_or_eof_loss(self):
        for action in ("missing","extra","temp","duplicate","partial","truncated","length","sha","base64"):
            result=result_fixture();container=result["TailRawEvidence"];row=container["Files"][0]
            if action=="missing":container["Files"].pop()
            elif action=="extra":container["Files"].append(copy.deepcopy(row))
            elif action=="temp":row["Name"]+=".tmp"
            elif action=="duplicate":container["Files"][1]=copy.deepcopy(row)
            elif action=="partial":row["Partial"]=True
            elif action=="truncated":row["Truncated"]=True
            elif action=="length":row["CapturedBytes"]+=1
            elif action=="sha":row["CapturedSha256"]="A"*64
            elif action=="base64":row["ContentBase64"]+="="
            with self.subTest(action=action),self.assertRaises(ValueError):r.verify_capture_bytes(r.canonical(result),NONCE)

    def test_rehashed_misbindings_still_rejected(self):
        for key,value in (("execution_nonce","a"*32),("process_id",123),("process_created_filetime",987),("endpoint","UDP6_7898"),("socket_raw","0000000000000081"),("tail_started_filetime",999999999)):
            result=result_fixture();row=result["TailRawEvidence"]["Files"][0]
            old=base64.b64decode(row["ContentBase64"]);changed=replace(old,key,value)
            replacement=raw_row(row["Name"],changed,True)
            result["TailRawEvidence"]["Files"][0]=replacement
            result["TailRawEvidence"]["TotalCapturedBytes"]+=len(changed)-len(old)
            with self.subTest(key=key),self.assertRaises(ValueError):r.verify_capture_bytes(r.canonical(result),NONCE)

    def test_native_record_delivery_and_safety_failures_rejected(self):
        for before,after in ((b"output_complete=1",b"output_complete=0"),(b"output_partial=0",b"output_partial=1"),
                             (b"CLEANUP_FLAGS=0",b"CLEANUP_FLAGS=1"),(b"recovery_admissible=1",b"recovery_admissible=0"),
                             (b"process_timed_out=0",b"process_timed_out=1"),(b"cleanup_error=0",b"cleanup_error=1")):
            result=result_fixture();container=result["Native"]["RawTextEvidence"];row=container["Files"][0];raw=base64.b64decode(row["ContentBase64"])
            changed=raw.replace(before,after,1);container["Files"][0]=raw_row(row["Name"],changed);container["TotalCapturedBytes"]+=len(changed)-len(raw)
            with self.subTest(before=before),self.assertRaises(ValueError):r.verify_capture_bytes(r.canonical(result),NONCE)

    def test_projection_is_checked_against_raw_bytes_and_cannot_be_authority(self):
        for key,value in (("ProcessId",1004),("CanonicalPacketLfSha256","A"*64),("RawPacketCapturedSha256","A"*64),("RawPacketCapturedBytes",True)):
            result=result_fixture()
            result["TailPacketEvidence"][0][key]=value
            result["TailRawEvidence"]["PacketEvidence"]=copy.deepcopy(result["TailPacketEvidence"])
            with self.subTest(key=key),self.assertRaises(ValueError):r.verify_capture_bytes(r.canonical(result),NONCE)

    def test_raw_remoting_only_three_exact_top_level_fields_are_removed(self):
        result=result_fixture();native=copy.deepcopy(result["Native"])
        result.update({"PSComputerName":"CNG-A7-Disposable-Offline-20261028","RunspaceId":"c0c18d3e-6be0-4f95-b545-8182e993d69b","PSShowComputerName":True})
        report=r.verify_capture_bytes(r.canonical(result),NONCE)
        self.assertEqual(report["original_native"],native)
        self.assertEqual(report["transport_projection"]["native_canonical_sha256"],r.digest(r.canonical(native)))
        self.assertFalse(report["transport_projection"]["native_modified"])
        for key in r.TRANSPORT_KEYS:
            changed=copy.deepcopy(result);del changed[key]
            with self.subTest(key=key),self.assertRaisesRegex(ValueError,"REMOTING_EXACT_FIELDS"):r.verify_capture_bytes(r.canonical(changed),NONCE)
        changed=copy.deepcopy(result);changed["UnexpectedTransportField"]=True
        with self.assertRaisesRegex(ValueError,"REMOTING_EXACT_FIELDS"):r.verify_capture_bytes(r.canonical(changed),NONCE)

    def test_json_duplicate_keys_nonfinite_and_bool_integer(self):
        for raw in (b'{"Schema":1,"Schema":2}',b'{"a":NaN}',b'[]',b'{"n":Infinity}'):
            with self.assertRaises(ValueError):r.read_json(raw)
        self.assertFalse(r.integer(True))
        self.assertFalse(r.integer(1.0))


def native_probe_object(raw, symbol="__imp_NtSetInformationFile", *, section=0, storage=2):
    """Append one fabricated external; existing relocations and symbols stay intact."""
    pointer,count=struct.unpack_from("<II",raw,8)
    strings_at=pointer+18*count
    strings=bytearray(raw[strings_at:])
    name_at=len(strings)
    strings.extend(symbol.encode("ascii")+b"\0")
    struct.pack_into("<I",strings,0,len(strings))
    row=struct.pack("<8sIhHBB",b"\0"*4+struct.pack("<I",name_at),0,section,0,storage,0)
    result=bytearray(raw[:strings_at]+row+strings)
    struct.pack_into("<I",result,12,count+1)
    return bytes(result)


class StaticArtifactTests(unittest.TestCase):
    def test_own_coff_structure_and_forbidden_capabilities(self):
        from test_a750p0_diagnostic_coff_review import coff
        for symbol in ("DuplicateHandle","GetCurrentProcessId","NtSetInformationFile"):
            names,aux,primary=r.coff_symbols(coff([{"name":symbol}]))
            self.assertEqual(names,[symbol])
            self.assertEqual(aux,[])
            self.assertEqual(len(primary),1)
        raw=coff()
        for changed in (b"MZ"+raw[2:],raw[:-1],raw+b"x",b"\0\0\xff\xff"+raw[4:]):
            with self.assertRaises(ValueError):r.coff_symbols(changed)
        changed=bytearray(raw);struct.pack_into("<I",changed,8,1)
        with self.assertRaises(ValueError):r.coff_symbols(bytes(changed))

    def test_image_role_gate_precedes_parsers(self):
        for name,kind in (("CNG-LabProbe-Diagnostic-V2-Target.exe","writer"),("CNG-A750P0-Diagnostic-V4.exe","probe"),("old-probe.exe","probe")):
            with self.assertRaisesRegex(ValueError,"IMAGE_NAME_ROLE"):
                r.verify_compiled_image(b"",b"",b"",b"",name=name,kind=kind)

    def test_linked_probe_cannot_gain_process_or_extra_file_capabilities(self):
        from test_a750p0_diagnostic_v4_stack_review import fixture
        from test_a750p0_v3_link_review import fabricated_pe, fabricated_exports
        image=bytearray(fabricated_pe());struct.pack_into("<Q",image,0x98+72,1048576)
        def imports(extra=(),dll="KERNEL32.dll"):
            socket={"WSAStartup","WSACleanup","WSASocketW","WSAGetLastError","connect","send","recv","getsockopt","getsockname","setsockopt","closesocket","ioctlsocket","select"}
            kernel=r.REQUIRED_PROBE-socket-{r.NATIVE_FILE_API}
            text="Dump of file C:\\fixture\\CNG-LabProbe-Diagnostic-V2-Target.exe\n  Section contains the following imports:\n    WS2_32.dll\n"
            text+="".join(f"      {i:X} {name}\n" for i,name in enumerate(sorted(socket)))
            text+="    "+dll+"\n"+"".join(f"      {i:X} {name}\n" for i,name in enumerate(sorted(kernel|set(extra))))
            text+="    NTDLL.dll\n      0 NtSetInformationFile\n"
            return text.encode()
        raw,_=fixture(names={"main":"wmain","tail":"?RunUdpWithTail@fixture@@"},edges={"main":("tail",)})
        raw=native_probe_object(raw)
        report=r.verify_compiled_image(bytes(image),raw,imports(),fabricated_exports().encode(),name="CNG-LabProbe-Diagnostic-V2-Target.exe",kind="probe")
        self.assertFalse(report["images_executed"])
        self.assertTrue(report["object_passed"])
        for symbol in ("OpenProcess","CreateProcessW","DeleteFileW","SetEnvironmentVariableW","VirtualAllocEx","CreateRemoteThreadEx","SetFileInformationByHandle","GetProcAddress","LoadLibraryW"):
            with self.subTest(symbol=symbol),self.assertRaises(ValueError):
                r.verify_compiled_image(bytes(image),raw,imports([symbol]),fabricated_exports().encode(),name="CNG-LabProbe-Diagnostic-V2-Target.exe",kind="probe")
        for symbol in ("OpenProcess","CreateProcessW","DeleteFileW","VirtualAllocEx","ReadFile","SetFileInformationByHandle","GetProcAddress","LoadLibraryW"):
            changed,_=fixture(names={"main":"wmain","tail":"__imp_"+symbol},edges={"main":("tail",)})
            changed=native_probe_object(changed)
            with self.subTest(symbol=symbol),self.assertRaises(ValueError):
                r.verify_compiled_image(bytes(image),changed,imports(),fabricated_exports().encode(),name="CNG-LabProbe-Diagnostic-V2-Target.exe",kind="probe")

    def test_native_import_is_exact_static_probe_only_and_has_exact_dll_origin(self):
        from test_a750p0_diagnostic_v4_stack_review import fixture
        from test_a750p0_v3_link_review import fabricated_pe, fabricated_exports
        image=bytearray(fabricated_pe());struct.pack_into("<Q",image,0x98+72,1048576)
        clean,_=fixture(names={"main":"wmain","tail":"?RunUdpWithTail@fixture@@"},edges={"main":("tail",)})
        obj=native_probe_object(clean);exports=fabricated_exports().encode()
        sockets={"WSAStartup","WSACleanup","WSASocketW","WSAGetLastError","connect","send","recv","getsockopt","getsockname","setsockopt","closesocket","ioctlsocket","select"}
        def imports(dll="NTDLL.dll",symbols=("NtSetInformationFile",),*,native=True,extra_groups=()):
            groups=[("WS2_32.dll",sockets),("KERNEL32.dll",r.REQUIRED_PROBE-sockets-{r.NATIVE_FILE_API})]
            if native:groups.append((dll,symbols))
            groups.extend(extra_groups)
            text="Dump of file C:\\fixture\\CNG-LabProbe-Diagnostic-V2-Target.exe\n  Section contains the following imports:\n"
            for module,values in groups:
                text+="    "+module+"\n"+"".join(f"      {i:X} {symbol}\n" for i,symbol in enumerate(sorted(values)))
            return text.encode()
        def verify(object_bytes=obj,import_bytes=None):
            return r.verify_compiled_image(bytes(image),object_bytes,imports() if import_bytes is None else import_bytes,exports,name="CNG-LabProbe-Diagnostic-V2-Target.exe",kind="probe")
        self.assertTrue(verify()["imports_passed"])
        for value in (imports(native=False),imports(dll="KERNEL32.dll"),imports(dll="evil.dll"),
                      imports(symbols=("NtSetInformationFile","NtQueryInformationFile")),
                      imports(symbols=("NtSetInformationFile","ordinary_name")),
                      imports(symbols=("NtSetInformationFile","ZwSetInformationFile")),
                      imports(extra_groups=(("KERNEL32.dll",("NtSetInformationFile",)),))):
            with self.subTest(import_bytes=value),self.assertRaises(ValueError):verify(import_bytes=value)
        with self.assertRaisesRegex(ValueError,"COFF_REQUIRED_NATIVE_IMPORT"):verify(object_bytes=clean)
        for section,storage in ((1,2),(0,3)):
            with self.subTest(section=section,storage=storage),self.assertRaisesRegex(ValueError,"COFF_REQUIRED_NATIVE_IMPORT"):
                verify(object_bytes=native_probe_object(clean,section=section,storage=storage))
        for symbol in ("__imp_NtQueryInformationFile","__imp_ZwSetInformationFile","__imp_GetProcAddress","__imp_LoadLibraryExW"):
            with self.subTest(symbol=symbol),self.assertRaises(ValueError):
                verify(object_bytes=native_probe_object(obj,symbol))
        for name,(role,kind) in r.IMAGE_ROLES.items():
            if kind=="probe":continue
            with self.subTest(role=role),self.assertRaisesRegex(ValueError,"COFF_NATIVE_API"):
                r.verify_compiled_image(bytes(image),obj,b"",exports,name=name,kind=kind)
            dump=("Dump of file C:\\fixture\\"+name+"\n  Section contains the following imports:\n    KERNEL32.dll\n      0 GetCurrentProcess\n    NTDLL.dll\n      0 NtSetInformationFile\n").encode()
            with self.subTest(role=role,layer="PE"),self.assertRaisesRegex(ValueError,"IMPORT_DLL_ALLOWLIST"):
                r.verify_compiled_image(bytes(image),clean,dump,exports,name=name,kind=kind)

    def test_probe_legacy_entry_reachable_rejected(self):
        from test_a750p0_diagnostic_v4_stack_review import fixture
        # Structural parser itself preserves both identities; graph gate must
        # reject the call even when its function name occurs only in COFF.
        raw,_=fixture(names={"main":"wmain","old":"CngUnusedLegacyProbeEntry","tail":"?RunUdpWithTail@fixture@@"},edges={"main":("old","tail")})
        raw=native_probe_object(raw)
        _,stack,_=r.load_helpers();parsed=stack.CompiledFrames(raw)
        self.assertIn(parsed.functions["CngUnusedLegacyProbeEntry"],parsed.graph[parsed.functions["wmain"]])
        from test_a750p0_v3_link_review import fabricated_pe, fabricated_exports
        image=bytearray(fabricated_pe());struct.pack_into("<Q",image,0x98+72,1048576)
        sockets={"WSAStartup","WSACleanup","WSASocketW","WSAGetLastError","connect","send","recv","getsockopt","getsockname","setsockopt","closesocket","ioctlsocket","select"}
        text="Dump of file C:\\fixture\\CNG-LabProbe-Diagnostic-V2-Target.exe\n  Section contains the following imports:\n"
        for dll,names in (("WS2_32.dll",sockets),("KERNEL32.dll",r.REQUIRED_PROBE-sockets-{r.NATIVE_FILE_API}),("NTDLL.dll",{r.NATIVE_FILE_API})):
            text+="    "+dll+"\n"+"".join(f"      {i:X} {symbol}\n" for i,symbol in enumerate(sorted(names)))
        with self.assertRaisesRegex(ValueError,"LEGACY_PROBE_ENTRY_REACHABLE"):
            r.verify_compiled_image(bytes(image),raw,text.encode(),fabricated_exports().encode(),name="CNG-LabProbe-Diagnostic-V2-Target.exe",kind="probe")

    def test_native_publication_source_preserves_leaf_layout_sharing_and_pending_ownership(self):
        probe=(r.ROOT/r.PROBE).read_bytes();header=(r.ROOT/r.TAIL_HEADER).read_bytes()
        r.verify_publication_source(probe,header)
        mutations=(
            ("probe",b"__declspec(dllimport)",b""),
            ("probe",b"NtSetInformationFile(",b"ZwSetInformationFile("),
            ("probe",b"FILE_SHARE_READ,nullptr",b"FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr"),
            ("probe",b"DELETE|FILE_READ_ATTRIBUTES,FALSE,0",b"DELETE|FILE_READ_ATTRIBUTES,TRUE,0"),
            ("probe",b"if(!owner->request.Prepare(leaf))return false;",b""),
            ("probe",b"owner->directories=std::move(directories);",b""),
            ("header",b"RootDirectory)==8",b"RootDirectory)==4"),
            ("header",b"sizeof(RenameInformationAmd64)==24",b"sizeof(RenameInformationAmd64)==20"),
            ("header",b"kFileRenameInformation=10",b"kFileRenameInformation=65"),
            ("header",b"kStatusPending=0x103",b"kStatusPending=0"),
            ("header",b"if(!CanonicalLeaf(leaf))return false;",b""),
            ("header",b"(void)owner.release();",b"owner.reset();"),
            ("header",b"return status==kStatusSuccess;",b"return status>=0;"),
        )
        for target,before,after in mutations:
            raw=probe if target=="probe" else header
            self.assertIn(before,raw)
            changed=raw.replace(before,after)
            with self.subTest(target=target,before=before),self.assertRaises(ValueError):
                r.verify_publication_source(changed if target=="probe" else probe,changed if target=="header" else header)
        with self.assertRaisesRegex(ValueError,"SOURCE_NATIVE_CAPABILITY"):
            r.verify_publication_source(probe+b"\nvoid* suspicious = GetProcAddress();\n",header)

    def test_closed_includes_and_raw_absolute_paths(self):
        self.assertEqual(r.include_dependencies(r.PROBE,b'#include "CNG-LabProbe-Diagnostic-V2.cpp"\n#include "../a750p0_udp_tail_v1.hpp"\n'),["wfp_lab/CNG-LabProbe-Diagnostic-V2.cpp","a750p0_udp_tail_v1.hpp"])
        for token in ("../../escape.hpp","C:\\escape.hpp","/escape.hpp"):
            with self.assertRaises(ValueError):r.include_dependencies(r.PROBE,('#include "'+token+'"\n').encode())

    def test_export_source_manifest_and_extra_file_fail_closed(self):
        from test_a750p0_diagnostic_v4_stack_review import fixture
        raw,_=fixture(names={"main":"main"},edges={})
        names,_,_=r.coff_symbols(raw)
        self.assertIn("main",names)
        with self.assertRaisesRegex(ValueError,"COMPILED_SET_SHAPE"):
            r.verify_compiled_set(Path("/not-read"),{"Schema":"old9","Images":[],"extra":True})
        with self.assertRaisesRegex(ValueError,"COMPILED_SET_SCHEMA"):
            r.verify_compiled_set(Path("/not-read"),{"Schema":"old9","Images":[]})


class BuildManifestTests(unittest.TestCase):
    def setUp(self):
        from test_a750p0_diagnostic_v4_stack_review import fixture
        from test_a750p0_v3_link_review import fabricated_pe, fabricated_exports
        self.temporary=tempfile.TemporaryDirectory(prefix="udp-tail-review-v1-build-")
        self.addCleanup(self.temporary.cleanup)
        self.root=Path(self.temporary.name);self.export=self.root/"export";self.export.mkdir()
        self.request_path=self.root/"request.json";self.result_path=self.root/"returned.json"
        self.sources={name:("FABRICATED_SOURCE_FIXTURE:"+name).encode() for name in r.TOOL_SOURCES}
        self.source_manifest={"schema":"FABRICATED_SOURCE_MANIFEST_FOR_EXPORT_GATE_TEST_ONLY"}
        self.patch=patch.object(r,"source_manifest",return_value=(self.source_manifest,self.sources));self.patch.start();self.addCleanup(self.patch.stop)
        self.request={"Schema":r.REQUEST_SCHEMA,"BuildNonce":NONCE,"ApprovalReference":"fabricated-only",
                      "Sources":[{"Name":name,"Bytes":len(self.sources[name]),"Sha256":r.digest(self.sources[name])} for name in r.TOOL_SOURCES],"V4Package":None,"ToolsReceipt":None}
        self.request_path.write_bytes(r.canonical(self.request))
        stage=r.GUEST_LOCAL+"\\CNG-A750P0-Diagnostic-Preparation-"+NONCE
        result={key:None for key in r.COMMON_RESULT_KEYS}
        result.update({"Schema":r.RESULT_SCHEMA,"Mode":"ToolsBuildOnly","BuildNonce":NONCE,"ExecutionNonce":"","RequestSha256":r.digest(self.request_path.read_bytes()),
                       "RequestRoot":r.GUEST_LOCAL+"\\CNG-A750P0-UdpTail-Diagnostic-V1-Package-"+NONCE,"ApprovalReference":"fabricated-only","Sources":self.request["Sources"],
                       "PostGuestGuardPassed":True,"PrimaryError":None,"CleanupErrors":[],"TailRawEvidence":None,"TailPacketEvidence":[],"TailValuesAvailable":None,
                       "AutomaticRetryCount":0,"ToolExecutionCount":0,"ToolsBuildOnlyCompleted":True,"BuildOnlyCompleted":False,"Classification":"TOOLS_BUILD_ONLY_REQUIRES_HOST_IMPORT_REVIEW",
                       "EvidenceDirectory":stage,"Command":command(0),"Native":None,"Toolchain":[]})
        for key in ("ExecutionRequested","ExecutionCommandStarted","RequiresExactVmEmergencyOff","TailRawCaptureComplete","TailCaptureComplete","TailAssociationComplete","NeedsOfflineReview","AuditPolicyChanged","ProductionAuthorized","StrictVerdictChanged"):
            result[key]=False
        facts={"Manufacturer":"Microsoft Corporation","Model":"Virtual Machine","ComputerName":"DESKTOP-PKUS0NG","Build":"26300","Sid":"S-1-5-21-3004590264-1843702673-2202981626-1001","TimeZone":"China Standard Time","PhysicalNICs":0,"IsAdministrator":True,"Utc":"2026-11-05T00:00:00Z","LocalTime":"2026-11-05T08:00:00"}
        result["Before"]=facts;result["After"]=copy.deepcopy(facts)
        result["ResultFileIdentity"]={"Role":"PersistedResult","Kind":"Evidence","Path":stage+"\\result.json","Bytes":123,"Sha256":"F"*64}
        exports=fabricated_exports().encode();contents={"WinsockExports":exports}
        socket={"WSAStartup","WSACleanup","WSASocketW","WSAGetLastError","connect","send","recv","getsockopt","getsockname","setsockopt","closesocket","ioctlsocket","select"}
        for number,(name,(role,kind)) in enumerate(list(r.IMAGE_ROLES.items())[:3]):
            image=bytearray(fabricated_pe());struct.pack_into("<Q",image,0x98+72,1048576);image[0x200]=number
            obj,_=fixture(names={"main":"wmain","tail":"?RunUdpWithTail@fixture@@"} if kind=="probe" else {"main":"wmain"},edges={"main":("tail",)} if kind=="probe" else {})
            if kind=="probe":obj=native_probe_object(obj)
            groups={"WS2_32.dll":socket,"KERNEL32.dll":r.REQUIRED_PROBE-socket-{r.NATIVE_FILE_API},"NTDLL.dll":{r.NATIVE_FILE_API}} if kind=="probe" else {"IPHLPAPI.dll":{"GetExtendedTcpTable","GetExtendedUdpTable"}}
            text="Dump of file "+stage+"\\build\\"+name+"\n  Section contains the following imports:\n"
            for dll,names in groups.items():
                text+="    "+dll+"\n"+"".join(f"      {i:X} {symbol}\n" for i,symbol in enumerate(sorted(names)))
            contents[role+"Exe"]=bytes(image);contents[role+"Object"]=obj;contents[role+"Imports"]=text.encode()
        content_map=r.build_file_map("ToolsBuildOnly")
        artifacts=[];files=[]
        for role,(name,relative) in content_map.items():
            data=contents[role];(self.export/name).write_bytes(data)
            identity={"Role":role,"Kind":"BuildArtifact","Path":stage+"\\"+relative,"Bytes":len(data),"Sha256":r.digest(data)};artifacts.append(identity)
            files.append({"Role":role,"Name":name,"GuestPath":identity["Path"],"Bytes":len(data),"Sha256":r.digest(data)})
        result["Artifacts"]=artifacts
        tools=[]
        for index,role in enumerate(("Target","NonTarget","Endpoint")):
            artifact=next(row for row in artifacts if row["Role"]==role+"Exe")
            row={"Role":role,**{key:artifact[key] for key in ("Path","Bytes","Sha256")}}
            if index<2:row.update({"AppIdBytes":128,"AppIdSha256":("A" if index==0 else "B")*64})
            tools.append(row)
        result["ToolBindings"]=tools
        result["AppIdQueries"]=[{"Role":row["Role"],"ApiStatus":0,"Bytes":row["AppIdBytes"],"Sha256":row["AppIdSha256"]} for row in tools[:2]]
        generated=r.binding_bytes(tools);result["GeneratedBindings"]={"Bytes":len(generated),"Sha256":r.digest(generated),"ContentBase64":base64.b64encode(generated).decode()}
        raw_rows=[]
        for role,name,data in (("BuildStdout","build.stdout.txt",b"fabricated compiler log"),("BuildStderr","build.stderr.txt",b"")):
            (self.export/name).write_bytes(data);contents[role]=data
            files.append({"Role":role,"Name":name,"GuestPath":stage+"\\"+name,"Bytes":len(data),"Sha256":r.digest(data)})
            raw_rows.append(raw_row(name,data))
        for role in ("TargetImports","NonTargetImports","EndpointImports","WinsockExports"):
            name,relative=content_map[role];raw_rows.append(raw_row(relative,contents[role]))
        result["RawTextEvidence"]={"Schema":"CNG_A750P0_DIAGNOSTIC_V4_INLINE_TEXT_V1","RequestSha256":result["RequestSha256"],"OperationNonce":NONCE,"PerFileLimitBytes":262144,"TotalLimitBytes":6*262144,"TotalCapturedBytes":sum(row["CapturedBytes"] for row in raw_rows),"Files":raw_rows,"Complete":True}
        self.manifest={"Schema":r.EXPORT_SCHEMA,"BuildNonce":NONCE,"Mode":"ToolsBuildOnly","RequestSha256":result["RequestSha256"],"SourceManifestSha256":r.digest(r.canonical(self.source_manifest)),"Files":files,"TotalBytes":sum(row["Bytes"] for row in files)}
        self.result=result;self.save()
    def save(self):
        self.result_path.write_bytes(r.canonical(self.result));(self.export/"export-manifest.json").write_bytes(r.canonical(self.manifest))
    def verify(self):
        return r.verify_build(self.result_path,self.request_path,self.export,NONCE,outer_pins={})
    def test_real_parsers_validate_fabricated_three_image_export(self):
        report=self.verify()
        self.assertEqual(len(report["images"]),3)
        self.assertFalse(report["tools_executed_by_reviewer"])
        self.assertNotEqual(report["host_return_sha256"],report["actual_guest_saved_identity"]["Sha256"])
    def test_manifest_source_schema_role_and_total_negative(self):
        original=copy.deepcopy(self.manifest)
        for key,value in (("Schema","old9"),("SourceManifestSha256","0"*64),("RequestSha256","0"*64),("TotalBytes",True)):
            self.manifest=copy.deepcopy(original);self.manifest[key]=value;self.save()
            with self.subTest(key=key),self.assertRaises(ValueError):self.verify()
        for key,value in (("Role","Writer"),("Name","old-probe.exe"),("GuestPath",r"C:\\elsewhere.exe"),("Bytes",True),("Sha256","A"*64)):
            self.manifest=copy.deepcopy(original);self.manifest["Files"][0][key]=value;self.save()
            with self.subTest(key=key),self.assertRaises(ValueError):self.verify()
    def test_extra_file_hardlink_and_corrupt_image_are_not_accepted(self):
        extra=self.export/"unexpected.tmp";extra.write_bytes(b"leftover")
        with self.assertRaisesRegex(ValueError,"EXACT_FILE_SET"):self.verify()
        extra.unlink()
        image=self.export/"CNG-LabProbe-Diagnostic-V2-Target.exe";data=image.read_bytes();image.write_bytes(data+b"!")
        with self.assertRaisesRegex(ValueError,"EXPORT_BYTES"):self.verify()
    def test_source_request_appid_and_raw_identity_not_json_flags(self):
        original=copy.deepcopy(self.result)
        for action in ("source","appid","raw","generated","command"):
            self.result=copy.deepcopy(original)
            if action=="source":self.result["Sources"][0]["Bytes"]+=1
            elif action=="appid":self.result["AppIdQueries"][0]["ApiStatus"]=False
            elif action=="raw":self.result["RawTextEvidence"]["Files"][0]["Partial"]=True
            elif action=="generated":self.result["GeneratedBindings"]["Sha256"]="A"*64
            elif action=="command":self.result["Command"]["ContainmentVerified"]=1
            self.save()
            with self.subTest(action=action),self.assertRaises(ValueError):self.verify()
    def test_exact_remoting_metadata_is_preserved_and_native_unchanged(self):
        self.result.update({"PSComputerName":"CNG-A7-Disposable-Offline-20261028","RunspaceId":"c0c18d3e-6be0-4f95-b545-8182e993d69b","PSShowComputerName":True});self.save()
        report=self.verify();projection=report["transport_projection"]
        self.assertTrue(projection["transport_present"])
        self.assertFalse(projection["native_modified"])
        for key,value in (("PSComputerName","wrong-vm"),("RunspaceId","00000000-0000-0000-0000-000000000000"),("PSShowComputerName",1)):
            changed={**self.result,key:value};self.result_path.write_bytes(r.canonical(changed))
            with self.subTest(key=key),self.assertRaisesRegex(ValueError,"REMOTING_IDENTITY"):self.verify()


CPP_CROSSCHECK = r'''
#include "a750p0_diagnostic_experiment.hpp"
#include "a750p0_udp_tail_v1.hpp"
#include <iostream>
#include <string>
std::string Unhex(const std::string& s){std::string out;for(std::size_t i=0;i<s.size();i+=2)out+=static_cast<char>(std::stoul(s.substr(i,2),nullptr,16));return out;}
std::string Hex(const std::string& s){constexpr char d[]="0123456789ABCDEF";std::string o;for(const unsigned char c:s){o+=d[c>>4];o+=d[c&15];}return o;}
int main(){std::string line;while(std::getline(std::cin,line)){
 if(line.size()<2)return 2;
 const char mode=line[0];const auto raw=Unhex(line.substr(2));
 if(mode=='P'){cng::p0::probe_v2::Packet p;std::string text;const bool valid=cng::p0::probe_v2::Parse(raw,p);
  if(!valid){std::cout<<"0\n";continue;}const auto a=cng::p0::probe_v2::Assess(p);if(!cng::p0::probe_v2::Format(p,text))return 3;
  std::cout<<"1 "<<Hex(text)<<" "<<a.ExitCode()<<" "<<a.diagnostics_complete<<" "<<a.ConsistentWithExpectedBlock()<<" "<<cng::p0::probe_v2::StageName(a.failure_stage)<<" "<<a.wsa_error<<'\n';
 }else{cng::p0::udp_tail_v1::Sidecar s;if(!cng::p0::udp_tail_v1::Parse(raw,s)){std::cout<<"0\n";continue;}
 const auto a=cng::p0::udp_tail_v1::Assess(s);std::cout<<"1 "<<a.capture_complete<<" "<<a.value_available<<" "<<a.value_valid<<'\n';}
}return 0;}
'''


@unittest.skipUnless(shutil.which("g++"),"portable g++ differential fixture unavailable on this runner")
class FrozenCppDifferentialTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary=tempfile.TemporaryDirectory(prefix="udp-tail-review-v1-cpp-")
        directory=Path(cls.temporary.name)
        cls.cpp=directory/"cross.cpp";cls.exe=directory/"cross"
        cls.cpp.write_text(CPP_CROSSCHECK)
        subprocess.run(["g++","-std=c++17","-Wall","-Wextra","-Werror","-pedantic","-I",str(r.ROOT),str(cls.cpp),"-o",str(cls.exe)],check=True,capture_output=True,timeout=90)
    @classmethod
    def tearDownClass(cls):cls.temporary.cleanup()
    def compare(self,mode,wires):
        output=subprocess.run([str(self.exe)],input="".join(mode+" "+raw.hex().upper()+"\n" for raw in wires).encode(),capture_output=True,check=True,timeout=30).stdout.decode().splitlines()
        self.assertEqual(len(output),len(wires))
        for raw,line in zip(wires,output):
            try:
                if mode=="P":
                    _,a,canonical=r.parse_packet(raw)
                    expected="1 "+canonical.hex().upper()+f' {a["exit_code"]} {int(a["diagnostics_complete"])} {int(a["expected_block"])} {a["stage"]} {a["wsa_error"]}'
                else:
                    t,p,a,_=r.parse_tail(raw);report=r.assess_tail(t,p,a)
                    expected=f'1 {int(report["capture_complete"])} {int(report["value_available"])} {int(report["value_valid"])}'
            except ValueError:expected="0"
            self.assertEqual(line,expected,raw[:120])
    def test_packet_parse_assess_format_crosscheck_and_rejections(self):
        wires=[]
        for index in range(30):
            for error in (0,10013,10060):
                raw=packet(index,error)
                wires.extend((raw,raw.replace(b"\n",b"\r\n")))
        base=packet(14,10060)
        for before,after in ((b"ack_match=0",b"ack_match=1"),(b"so_error=0",b"so_error=10013"),(b"local_scope=0",b"local_scope=1"),(b"local_port=49014",b"local_port=0"),(b"return=16",b"return=15"),(b"return=-1 wsa_error=10060",b"return=-1 wsa_error=0"),(b"elapsed_ms=3020",b"elapsed_ms=1")):
            wires.append(base.replace(before,after))
        wires.extend((base[:-1],base+b"\n",base.replace(b"\n",b"\r")))
        self.compare("P",wires)
    def test_tail_raw_anomalies_and_assessment_crosscheck(self):
        wires=[tail(index) for index in r.UDP_INVOCATIONS]
        for key,values in (("tail_value_raw",(-2147483647,-1,0,10013,65535,65536)),("tail_optlen_output",(-1,0,3,4,5)),("tail_api_return",(-1,0,1)),("tail_api_wsa_error",(0,10013,65536)),("tail_query_count",(0,1,2)),("tail_value_available",(0,1)),("tail_started_tick",(0,3114,3115,9999)),("close_before_filetime",(0,1,1400203)),("tail_attempted",(0,1))):
            wires.extend(replace(tail(),key,value) for value in values)
        wires.extend((tail(api=-1,error=10013,value=-2147483647),tail()[:-1],tail().replace(b"\n",b"\r\n")))
        self.compare("T",wires)


if __name__ == "__main__":
    unittest.main()

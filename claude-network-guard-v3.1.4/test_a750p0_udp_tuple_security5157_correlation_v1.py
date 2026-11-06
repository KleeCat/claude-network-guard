import base64
from copy import deepcopy
import json
import unittest

import a750p0_udp_tuple_security5157_correlation_v1 as review
from test_a750p0_security5157_correlation import guest, xml


NONCE = "0123456789abcdef" * 2
START = 134000000000000000
APP = r"\device\harddiskvolume4\users\kleecat\appdata\local\cng-probe\CNG-UdpTupleProbe-Diagnostic-V1-Target.exe"
APP_BYTES = (APP + "\0").encode("utf-16-le")
ADAPTER = "A" * 64
OP_HASH = "B" * 64
P = review.PREFIX


def timing(invocation):
    return START + (invocation - 4) * 100, START + (invocation - 4) * 100 + 80


def probe(invocation, *, failure="RECV", change_port=False, tail_value=0):
    family = 4 if invocation < 6 else 6
    identity = "TARGET" if invocation % 2 == 0 else "NONTARGET"
    address = review.ADDR_HEX[family]
    port = 49800 + invocation
    start, end = timing(invocation)
    stages = ["STARTUP", "SOCKET"] + (["IPV6_ONLY"] if family == 6 else [])
    stages += ["RECEIVE_TIMEOUT", "BIND", "PRE_LOCAL", "CONNECT", "SEND", "RECV"]
    if failure:
        stages = stages[:stages.index(failure) + 1]
    exchanged = "CONNECT" in stages
    socket_closed = stages[-1] not in ("STARTUP", "SOCKET")
    stages += ["SO_ERROR"] if exchanged else []
    stages += ["POST_LOCAL", "SOCKET_CLOSE"] if socket_closed else []
    stages += ["WSA_CLEANUP"] if failure != "STARTUP" else []
    bind_port = 0 if "BIND" in stages else None
    local_port = port if "PRE_LOCAL" in stages and failure != "PRE_LOCAL" else None
    ack = f"CNG_UDP1_ACK1 {NONCE} {invocation:02d}\n".encode("ascii") if failure is None else b""
    exit_code = 0 if failure is None and not change_port and 0 <= tail_value <= 65535 else 1
    if exchanged and not 0 <= tail_value <= 65535:
        exit_code = 3
    socket_raw = 0 if failure == "STARTUP" else (1 << 64) - 1 if failure == "SOCKET" else 834
    lines = [f"CNG_UDP_TUPLE_PROBE_V1 identity={identity} destination=UDP{family} phase=ACTIVE "
             f"raw_protocol=17 run_nonce={NONCE} invocation={invocation} calls={len(stages)}",
             f"SOCKET raw={socket_raw}"]
    post_port = port + int(change_port) if socket_closed else None
    for label, value in (("BIND_TUPLE", bind_port), ("PRE_TUPLE", local_port),
                         ("PEER_TUPLE", 7898 if exchanged else None), ("POST_TUPLE", post_port)):
        value_family, value_address, _, value_port = (family, address, 0, value) if value is not None else review.ZERO_TUPLE
        lines.append(f"{label} family={value_family} address_hex={value_address} scope=0 port={value_port}")
    lines.append(f"RECEIVED count={len(ack)} hex={ack.hex().upper() or '-'}")
    calls = {}
    for index, stage in enumerate(stages):
        tick = 2 * index + 1
        calls[stage] = start + tick, start + tick + 1
        error = 0
        returned = 50 if stage in ("SEND", "RECV") else 0
        if stage == failure:
            returned = 10091 if stage == "STARTUP" else -1
            error = 0 if stage == "STARTUP" else 10060 if stage == "RECV" else 10013
        lines.append(f"CALL index={index} stage={stage} return={returned} wsa_error={error} "
                     f"started_tick={tick} finished_tick={tick + 1} "
                     f"started_filetime={calls[stage][0]} finished_filetime={calls[stage][1]}")
    if exchanged:
        lines.append(f"TAIL_OPTION value_initial=-2147483647 value_raw={tail_value} optlen_input=4 optlen_output=4")
    lines.extend(("END CNG_UDP_TUPLE_PROBE_V1", ""))
    raw = "\n".join(lines).encode("ascii")
    return (f"{P}PROBE invocation={invocation} process_id={7000+invocation} process_created={start-1} "
            f"started_filetime={start} finished_filetime={end} exit={exit_code} output_bytes={len(raw)} "
            f"complete=1 truncated=0 timed_out=0 primary_error=0 cleanup_error=0 output_hex={raw.hex().upper()}"), calls


def stdout(probes):
    end = timing(7)[1]
    app_id = APP_BYTES.hex().upper()
    return "\n".join([
        f"{P}RUN nonce={NONCE}",
        *(f"{P}FILTER phase=1 slot={slot} id={67500+slot}" for slot in range(4)),
        *(line for line, _ in probes),
        f"{P}ACTIVE_WINDOW valid=1 start_filetime={START} end_filetime={end}",
        f"{P}EVENT_OBSERVATION count=0 complete=1 truncated=0 timed_out=0 malformed=0 collection_enabled=1 "
        f"keyword_mask=7 options_typed=1 options_unchanged=1 window_start={START} window_end={end}",
        f"{P}EVENT_LAYERS ipv4=48 ipv6=50 same_enumeration=1",
        f"{P}EVENT_TARGET_APPID bytes={len(APP_BYTES)} hex={app_id}",
        f"{P}PREFLIGHT_TARGET_APPID bytes={len(APP_BYTES)} hex={app_id}", "",
    ])


def evidence(raw):
    return {"Name": "candidate.stdout.txt", "State": "Captured", "CapturedBytes": len(raw),
            "ObservedBytes": len(raw), "ObservedBytesAfter": len(raw), "CapturedSha256": review.digest(raw),
            "ContentBase64": base64.b64encode(raw).decode("ascii"), "Partial": False, "Truncated": False, "Error": None}


def file_row(name, raw):
    return {"Name": name, "Length": len(raw), "Sha256": review.digest(raw),
            "Base64": base64.b64encode(raw).decode("ascii")}


def event(invocation, call_clock, *, record=123, changes=None, stamp=None, execution="450"):
    family = 4 if invocation == 4 else 6
    endpoint = review.ADDRESSES[family]
    fields = {"ProcessID": hex(7000 + invocation), "Application": APP, "Direction": "%%14593",
              "SourceAddress": endpoint, "SourcePort": str(49800 + invocation), "DestAddress": endpoint,
              "DestPort": "7898", "Protocol": "17", "FilterRTID": str(67502 + int(family == 6)),
              "LayerRTID": "48" if family == 4 else "50"}
    if changes:
        for key, value in changes.items():
            if value is None:
                del fields[key]
            else:
                fields[key] = value
    return xml(fields, stamp=review.filetime_utc(stamp or call_clock["CONNECT"][0]), record_id=str(record),
               execution=execution).encode("utf-8")


def security(window, events):
    utc_start = review.filetime_utc(int(window["StartFileTime"]))
    utc_end = review.filetime_utc(int(window["EndFileTime"]))
    query = dict(window, StartUtc=utc_start, EndUtc=utc_end, Channel="Security", PathType="LogName",
                 ReverseDirection=False, TolerateQueryErrors=False,
                 XPath=f"*[System[(EventID=5157) and TimeCreated[@SystemTime >= '{utc_start}' and @SystemTime <= '{utc_end}']]]")
    files = [file_row(f"record-{i:03d}.xml", raw) for i, raw in enumerate(events)]
    records = [{"Name": row["Name"], "Length": row["Length"], "OriginalLength": row["Length"],
                "Sha256": row["Sha256"], "RawSha256": row["Sha256"], "Truncated": False,
                "GuestReadbackVerified": True, "ValidationErrors": []} for row in files]
    diagnostic = dict(ReaderCreateAttempted=True, ReaderCreated=True, Exhausted=True, Complete=True,
                      Truncated=False, Malformed=False, TotalBudgetExceeded=False, ReadExceptionObserved=False,
                      ExceptionPhase=None, PrimaryError=None, CleanupErrors=[], ElapsedMs=100,
                      FirstReadStartedElapsedMs=1, FirstReadFinishedElapsedMs=10,
                      Settings=dict(PerCallMaxMs=2000, TotalBudgetMs=3000, MaxAttempts=64, MaxRecords=64,
                                    MaxXmlBytes=32768, MaxTotalXmlBytes=524288, AutomaticRetry=False,
                                    BatchSizeChanged=False, HardDeadline=False),
                      ReadAttempts=len(events) + 1, RequestedReadTimeoutMs=[2000] * (len(events) + 1),
                      Records=records, CapturedBytes=sum(map(len, events)))
    fields = dict(Nonce=NONCE, SourceSha256=ADAPTER, CoreSourceSha256=review.CORE_SHA256, Window=query,
                  Diagnostic=diagnostic, PostGuestGuardPassed=True, SourcesUnchanged=True, HardDeadline=False,
                  ProcessIdentityProved=False, ProductionAuthorized=False)
    before = dict(guest(timing(7)[1] + 1000), Sid=review.GUEST_SID)
    after = dict(guest(timing(7)[1] + 2000), Sid=review.GUEST_SID)
    meta = dict(fields, Schema="CNG_UDP_TUPLE_AUDIT_SECURITY5157_METADATA_V1", GuestSavedRenderedBytes=True,
                GuestBefore=before, GuestAfter=after)
    files.append(file_row("metadata.json", json.dumps(meta).encode("utf-8")))
    return dict(fields, Schema="CNG_UDP_TUPLE_AUDIT_SECURITY5157_V1", Complete=True, ExportError=None, Files=files,
                Finalization=dict(ObservedElapsedMs=110, ReaderCompleteAfterExport=True, TotalBudgetExceeded=False,
                                  HardDeadline=False))


def make_document(probes=None, event_factory=None, transform_stdout=None):
    if probes is None:
        probes = [probe(i, failure="RECV" if i % 2 == 0 else None) for i in range(4, 8)]
    text = stdout(probes)
    if transform_stdout is not None:
        text = transform_stdout(text)
    row = evidence(text.encode("utf-8"))
    pins = dict(nonce=NONCE, stdout_sha256=row["CapturedSha256"], target_app_id_sha256=review.digest(APP_BYTES),
                reader_adapter_sha256=ADAPTER)
    raw_text = {"Schema": "CNG_A750P0_UDP_TUPLE_DIAGNOSTIC_V1_INLINE_TEXT_V1", "OperationNonce": NONCE,
                "Complete": True, "Files": [row]}
    window = dict(StartFileTime=str(START), EndFileTime=str(timing(7)[1]), Source=review.WINDOW_SOURCE,
                  RawStdoutSha256=pins["stdout_sha256"], Nonce=NONCE)
    if event_factory is None:
        event_factory = lambda probes: [event(4, probes[0][1]), event(6, probes[2][1], record=124)]
    command = dict(Started=True, ContainmentVerified=True, TimedOut=False, PrimaryError=None, CleanupErrors=[],
                   ProcessId=333, CreationFileTime=START - 500, ExitCode=2)
    runner = dict(command, WatchdogIdentityHeld=True, WatchdogOutsideJobBeforeResume=True,
                  WatchdogOutsideJobAfterEmpty=True, WatchdogLost=False, Cancelled=False)
    finished = dict(Schema="CNG_CFA1_WATCHDOG_FINISHED_V1", Nonce=NONCE, OperationSha256=OP_HASH, Reason="NormalStop",
                    NativeCompletion="Verified", PolicyRestored=True, PacketDropUnchanged=True, Success=True,
                    PrimaryError=None, CleanupErrors=[])
    native = dict(Command=command, RawTextEvidence=raw_text, ExecutionCommandStarted=True, PostGuestGuardPassed=True,
                  RequiresExactVmEmergencyOff=False, PrimaryError=None, CleanupErrors=[])
    result = dict(Schema="CNG_UDP_TUPLE_AUDIT_GUEST_RESULT_V1", Mode="Execute", Nonce=NONCE, NativeAttempted=True,
                  NativeCompletion="Verified", PolicyRestored=True, PolicyObservedOriginal=True,
                  WatchdogCompletionVerified=True, PacketDropUnchanged=True, OperationSha256=OP_HASH,
                  WatchdogFinished=finished, NativeRunner=runner, Native=native, CancellationRequested=False,
                  ActiveWindow=window, Security5157=security(window, event_factory(probes)), Success=True,
                  PrimaryError=None, CleanupErrors=[])
    return result, pins


class CorrelationTests(unittest.TestCase):
    def check(self, result, expected, errors=False):
        self.assertEqual([case["code"] for case in result["cases"]], expected, result["admission_errors"])
        self.assertEqual(bool(result["admission_errors"]), errors, result)
        for key in ("process_identity_proved", "scope_attribution_proved", "filter_causality_proved",
                    "hard_deadline_proved", "production_authorized", "strict_verdict_changed",
                    "no_block_proved", "input_authenticity_proved", "independent_host_restore_proved"):
            self.assertIs(result[key], False)

    def test_two_metadata_matches_keep_original_timeout_and_tail(self):
        result = review.correlate(*make_document())
        self.check(result, ["Matched", "Matched"])
        self.assertTrue(result["all_metadata_matched"])
        for case in result["cases"]:
            self.assertEqual(case["probe_observation"]["first_original_api_failure"]["wsa_error"], 10060)
            self.assertEqual(case["probe_observation"]["so_error_raw"], 0)

    def test_ack_and_invalid_tail_still_independent_of_event(self):
        probes = [probe(4, failure=None), probe(5, failure=None), probe(6, tail_value=-1), probe(7, failure=None)]
        result = review.correlate(*make_document(probes))
        self.check(result, ["Matched", "Matched"])
        self.assertTrue(result["cases"][0]["probe_observation"]["ack_matched"])
        self.assertEqual(result["cases"][0]["probe_observation"]["probe_exit"], 0)
        self.assertEqual(result["cases"][1]["probe_observation"]["probe_exit"], 3)

    def test_empty_complete_reader(self):
        self.check(review.correlate(*make_document(event_factory=lambda _: [])), ["Missing", "Missing"])

    def test_each_metadata_disagreement_is_explicit(self):
        for field, value, reason in (
            ("ProcessID", "555", "pid"), ("SourcePort", "555", "local_port"), ("DestPort", "555", "remote_port"),
            ("SourceAddress", "::1", "local"), ("DestAddress", "::1", "remote"), ("Protocol", "6", "protocol"),
            ("Direction", "%%14592", "direction"), ("FilterRTID", "67503", "filter_id"), ("LayerRTID", "50", "layer_id"),
            ("Application", APP.replace("-Target.exe", "-NonTarget.exe"), "application"),
        ):
            with self.subTest(field=field):
                def events(probes):
                    return [event(4, probes[0][1], changes={field: value}, execution="7004")]
                result = review.correlate(*make_document(event_factory=events))
                self.check(result, ["Missing", "Missing"])
                self.assertIn(reason, result["cases"][0]["event_relations"][0]["mismatched_fields"])

    def test_system_pid_does_not_fill_missing_eventdata_pid(self):
        def events(probes):
            return [event(4, probes[0][1], changes={"ProcessID": None}, execution="7004")]
        result = review.correlate(*make_document(event_factory=events))
        self.check(result, ["Unavailable", "Missing"])
        self.assertEqual(result["cases"][0]["event_relations"][0]["missing_fields"], ["pid"])

    def test_query_window_is_not_the_exchange_window(self):
        for stage in ("PRE_LOCAL", "SO_ERROR", "POST_LOCAL", "SOCKET_CLOSE"):
            with self.subTest(stage=stage):
                def events(probes):
                    clock = probes[0][1]
                    return [event(4, clock, stamp=clock[stage][0])]
                result = review.correlate(*make_document(event_factory=events))
                self.check(result, ["Missing", "Missing"])
                self.assertFalse(result["cases"][0]["event_relations"][0]["in_exchange_window"])

    def test_two_distinct_matching_event_ids_are_ambiguous(self):
        def events(probes):
            clock = probes[0][1]
            return [event(4, clock), event(4, clock, record=124)]
        result = review.correlate(*make_document(event_factory=events))
        self.check(result, ["Ambiguous", "Missing"])
        self.assertEqual(result["cases"][0]["event_record_ids"], [123, 124])

    def test_mixed_exact_and_incomplete_rows_cannot_disambiguate(self):
        def events(probes):
            clock = probes[0][1]
            return [event(4, clock), event(4, clock, record=124, changes={"FilterRTID": None})]
        result = review.correlate(*make_document(event_factory=events))
        self.check(result, ["Unavailable", "Missing"])
        self.assertEqual(result["cases"][0]["matches"], 1)

    def test_failed_connect_and_failed_send_are_transport_windows(self):
        for stage in ("CONNECT", "SEND"):
            with self.subTest(stage=stage):
                probes = [probe(4, failure=stage), probe(5, failure=None), probe(6), probe(7, failure=None)]
                result = review.correlate(*make_document(probes))
                self.check(result, ["Matched", "Matched"])
                self.assertEqual(result["cases"][0]["binding"]["finished_filetime"], probes[0][1][stage][1])

    def test_incomplete_tuple_or_exchange_is_per_case_unavailable(self):
        for opts in ({"change_port": True}, *({"failure": stage} for stage in
                     ("STARTUP", "SOCKET", "RECEIVE_TIMEOUT", "BIND", "PRE_LOCAL"))):
            with self.subTest(opts=opts):
                probes = [probe(4, **opts), probe(5, failure=None), probe(6), probe(7, failure=None)]
                result = review.correlate(*make_document(probes, lambda probes: [event(6, probes[2][1])]))
                self.check(result, ["Unavailable", "Matched"])
                self.assertIsNone(result["cases"][0]["binding"])

    def test_all_stage_scope_and_transport_mismatches_fail_closed(self):
        guest_result, pins = make_document()
        for path, value in (
            (("PolicyRestored",), False), (("NativeRunner", "Cancelled"), True), (("Success",), False),
            (("Native", "PostGuestGuardPassed"), False), (("CancellationRequested",), True),
            (("NativeRunner", "CreationFileTime"), 1234), (("WatchdogFinished", "Nonce"), "c" * 32),
            (("ActiveWindow", "Nonce"), "c" * 32), (("Security5157", "Complete"), False),
            (("Security5157", "Window", "StartFileTime"), str(START - 1)),
            (("Security5157", "Diagnostic", "RequestedReadTimeoutMs"), [2000]),
            (("Security5157", "Diagnostic", "CapturedBytes"), 10),
            (("Security5157", "Files", 0, "Base64"), "bad"),
            (("Security5157", "Files", 1, "Sha256"), "F" * 64),
            (("Security5157", "Files", 2, "Name"), "record-002.xml"),
            (("Native", "RawTextEvidence", "Files", 0, "ObservedBytesAfter"), 123),
        ):
            with self.subTest(path=path):
                broken = deepcopy(guest_result)
                row = broken
                for key in path[:-1]:
                    row = row[key]
                row[path[-1]] = value
                self.check(review.correlate(broken, pins), ["Unavailable", "Unavailable"], errors=True)
        for key in ("stdout_sha256", "target_app_id_sha256", "reader_adapter_sha256"):
            with self.subTest(key=key):
                self.check(review.correlate(guest_result, dict(pins, **{key: "E" * 64})),
                           ["Unavailable", "Unavailable"], errors=True)

    def test_duplicate_and_malformed_xml_are_unavailable(self):
        for mode in ("duplicate_id", "outside_window", "doctype"):
            with self.subTest(mode=mode):
                def events(probes):
                    clock = probes[0][1]
                    raw = event(4, clock)
                    if mode == "duplicate_id":
                        return [raw, raw]
                    if mode == "outside_window":
                        return [event(4, clock, stamp=START - 1)]
                    return [b'<!DOCTYPE Event [<!ENTITY x "x">]>' + raw]
                self.check(review.correlate(*make_document(event_factory=events)),
                           ["Unavailable", "Unavailable"], errors=True)

    def test_stdout_row_duplicate_and_raw_crlf(self):
        self.check(review.correlate(*make_document(transform_stdout=lambda text: text.replace("\n", "\r\n"))),
                   ["Matched", "Matched"])
        self.check(review.correlate(*make_document(transform_stdout=lambda text: text.replace(
            f"{P}RUN ", f"> {P}RUN ").replace("\n", "\r\n"))), ["Matched", "Matched"])
        for transform in (
            lambda text: text.replace("phase=1 slot=2", "phase=1 slot=1"),
            lambda text: text.replace("ipv4=48 ipv6=50", "ipv4=48 ipv6=48"),
            lambda text: text.replace("invocation=6 process_id=7006", "invocation=5 process_id=7006"),
            lambda text: text.replace("exit=1 output_bytes=", "exit=0 output_bytes=", 1),
            lambda text: text.replace("\n", "\r\n", 1),
            lambda text: text + f"{P}RUN nonce={NONCE}\n",
            lambda text: text + f"> {P}RUN nonce={NONCE}\n",
            lambda text: text.replace(f"{P}RUN ", f">  {P}RUN "),
            lambda text: text.replace(f"{P}RUN nonce={NONCE}", f"> {P}RUN nonce={'c' * 32}"),
            lambda text: text.replace(f"{P}ACTIVE_WINDOW ", f"> {P}ACTIVE_WINDOW "),
        ):
            self.check(review.correlate(*make_document(transform_stdout=transform)),
                       ["Unavailable", "Unavailable"], errors=True)


if __name__ == "__main__":
    unittest.main()

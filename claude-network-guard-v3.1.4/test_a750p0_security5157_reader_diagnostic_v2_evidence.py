"""Constructed fixtures only; no Windows/event/VM/audit/policy/network API."""
import base64
import copy
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import a750p0_security5157_reader_diagnostic_v2_evidence as v

NONCE = 'a' * 32
SOURCE = 'A' * 64


def xml(time=v.START_UTC, extra=''):
    return (f'<Event xmlns="{v.NS[1:-1]}"><System><Provider Name="Microsoft-Windows-Security-Auditing" '
            'Guid="{54849625-5478-4994-A5BA-3E3B0328C30D}"/><EventID>5157</EventID>'
            f'<TimeCreated SystemTime="{time}"/><EventRecordID>123</EventRecordID>'
            '<Execution ProcessID="4"/><Channel>Security</Channel></System><EventData>'
            '<Data Name="ProcessID">0x1234</Data><Data Name="Application">\\device\\fixture.exe</Data>'
            '<Data Name="Direction">%%14593</Data><Data Name="SourceAddress">127.0.0.1</Data>'
            '<Data Name="SourcePort">49669</Data><Data Name="DestAddress">127.0.0.1</Data>'
            '<Data Name="DestPort">7898</Data><Data Name="Protocol">6</Data>'
            '<Data Name="FilterRTID">67501</Data><Data Name="LayerRTID">48</Data>'
            f'{extra}</EventData></Event>').encode()


def error(phase='Read'):
    return dict(Phase=phase, FullyQualifiedErrorId='FakeOnly', CategoryInfo='FakeOnly',
                Chain=[dict(Type='System.InvalidOperationException', Message='timeout message only',
                            MessageTruncated=False, HResultAvailable=True, HResult=-2146233079,
                            HResultHex='0x80131509', NativeErrorCodeAvailable=False, NativeErrorCode=None)],
                ChainTruncated=False)


def fixture(items=(), read_error=False):
    records, phases = [], []
    clock = 0

    def phase(name):
        nonlocal clock
        phases.append(dict(Phase=name, BeforeMs=clock, AfterMs=clock + 1))
        clock += 1

    phase('Create')
    phase('BatchSize')
    first_start = clock
    for index, data in enumerate(items):
        phase('Read')
        for name in ('ToXml', 'Capture', 'Save', 'DisposeRecord'):
            phase(name)
        records.append(dict(Name=f'record-{index:03}.xml', OriginalLength=len(data), Length=len(data),
                            Sha256=v.sha(data), RawSha256=v.sha(data), Truncated=False,
                            GuestReadbackVerified=True, ValidationErrors=[]))
    phase('Read')
    phase('DisposeReader')
    d = dict(Settings=copy.deepcopy(v.SETTINGS), Runtime=dict(PowerShellVersion='FAKE', ClrVersion='FAKE',
             EventLogReaderAssembly='FAKE', EventLogReaderAssemblyVersion='FAKE'),
             ReaderCreateAttempted=True, ReaderCreated=True, BatchSize=64,
             ReadAttempts=len(items)+1, CapturedBytes=sum(map(len, items)), ElapsedMs=clock,
             Exhausted=not read_error, Complete=not read_error, Truncated=False, Malformed=False,
             TotalBudgetExceeded=False, ReadExceptionObserved=read_error,
             ExceptionPhase='Read' if read_error else None, FirstReadStartedElapsedMs=first_start,
             FirstReadFinishedElapsedMs=first_start+1, RequestedReadTimeoutMs=[2000]*(len(items)+1),
             PrimaryError=error() if read_error else None, CleanupErrors=[], Phases=phases, Records=records)
    facts = dict(v.FACTS, Utc='2026-11-05T05:00:00.0000000Z')
    m = dict(Schema=v.SCHEMA, Nonce=NONCE, SourceSha256=SOURCE, Window=copy.deepcopy(v.WINDOW), Diagnostic=d,
             GuestBefore=copy.deepcopy(facts), GuestAfter=copy.deepcopy(facts), PostGuestGuardPassed=True,
             SourceUnchanged=True, Provenance=copy.deepcopy(v.PROVENANCE))
    return m, {r['Name']: data for r, data in zip(records, items)}


def encode(metadata, files, metadata_raw=None):
    files = dict(files)
    files['metadata.json'] = (json.dumps(metadata, ensure_ascii=True, separators=(',', ':')).encode()
                              if metadata_raw is None else metadata_raw)
    return json.dumps(dict(Schema=v.EXPORT_SCHEMA, Nonce=NONCE, SourceSha256=SOURCE,
                           Finalization=dict(ObservedElapsedMs=metadata['Diagnostic']['ElapsedMs'],
                                             TotalBudgetExceeded=metadata['Diagnostic']['TotalBudgetExceeded'],
                                             ReaderCompleteAfterExport=metadata['Diagnostic']['Complete'], HardDeadline=False),
                           Files=[dict(Name=name, Length=len(data), Sha256=v.sha(data),
                                       Base64=base64.b64encode(data).decode()) for name, data in files.items()]),
                      separators=(',', ':')).encode()


def check(raw):
    return v.validate_export(raw, nonce=NONCE, source_sha256=SOURCE)


def replace_phases(diagnostic, names):
    """Construct monotonic fake observations independently of the validator."""
    diagnostic['Phases'] = [dict(Phase=name, BeforeMs=i, AfterMs=i+1) for i, name in enumerate(names)]
    diagnostic['ElapsedMs'] = len(names)
    reads = [p for p in diagnostic['Phases'] if p['Phase'] == 'Read']
    diagnostic['ReadAttempts'] = len(reads)
    diagnostic['RequestedReadTimeoutMs'] = [2000] * len(reads)
    diagnostic['FirstReadStartedElapsedMs'] = reads[0]['BeforeMs'] if reads else None
    diagnostic['FirstReadFinishedElapsedMs'] = reads[0]['AfterMs'] if reads else None


class XmlTests(unittest.TestCase):
    def test_raw_tuple_pid_separation_and_endpoints(self):
        for boundary in (v.START_UTC, v.END_UTC):
            with self.subTest(boundary=boundary):
                p = v.parse_rendered_xml(xml(boundary))
                self.assertEqual(p['EventData']['ProcessID'], '0x1234')
                self.assertEqual(p['SystemExecutionProcessID'], '4')
                self.assertEqual(p['RawTuple']['Protocol'], '6')
                self.assertFalse(p['ProcessIdentityProved'])
        self.assertEqual(v.utc_filetime(v.START_UTC), int(v.START))
        self.assertEqual(v.utc_filetime(v.END_UTC), int(v.END))
        p = v.parse_rendered_xml(xml().replace(b'<Data Name="ProcessID">0x1234</Data>', b''))
        self.assertIsNone(p['RawTuple']['ProcessID'])
        self.assertEqual(p['SystemExecutionProcessID'], '4')

    def test_utc_rejections(self):
        for raw in ('2026-11-05T03:48:48.747967801Z', '2026-11-05T03:48:48+00:00',
                    '2026-13-05T03:48:48Z', '1600-01-01T00:00:00Z', True, 134383241287479678):
            with self.subTest(raw=raw), self.assertRaises(v.EvidenceError):
                v.utc_filetime(raw)
        self.assertEqual(v.utc_filetime('2026-11-05T03:48:48.747967800Z'), int(v.START))

    def test_xml_failures(self):
        good = xml()
        invalid = [xml('2026-11-05T03:48:48.7479677Z'), xml('2026-11-05T03:48:48.9915856Z'),
                   good.replace(b'EventID>5157', b'EventID>5156'), good.replace(b'Channel>Security', b'Channel>System'),
                   good.replace(b'Microsoft-Windows-Security-Auditing', b'Other'), good.replace(b'54849625', b'00000000'),
                   good.replace(b'<Execution ProcessID="4"/>', b'<Execution ProcessID="4"/><Execution ProcessID="5"/>'),
                   good.replace(b'<EventRecordID>123</EventRecordID>', b'<EventRecordID>1</EventRecordID><EventRecordID>2</EventRecordID>'),
                   good.replace(b'</EventData>', b'<Data Name="ProcessID">4</Data></EventData>'),
                   good.replace(b'>49669<', b'>65536<'), good.replace(b'>6<', b'>256<'),
                   good.replace(b'>0x1234<', b'>4294967296<'), good.replace(b'>67501<', b'>18446744073709551616<'),
                   good.replace(b'>%%14593<', b'>Outbound<'), good.replace(b'127.0.0.1', b'999.999.999.999'),
                   b'<!DOCTYPE Event [<!ENTITY x "x">]>' + good, b'\xff', b'\xef\xbb\xbf'+good,
                   good + b'x'*32768, b'<Event>', good.replace(b'>0x1234<', b'><b>1</b><'),
                   b'<?xml version="1.0" encoding="UTF-16"?>' + good,
                   good.replace(b'Name="ProcessID"', b'Name=""')]
        for index, raw in enumerate(invalid):
            with self.subTest(index=index), self.assertRaises(v.EvidenceError):
                v.parse_rendered_xml(raw)


class ExportTests(unittest.TestCase):
    def test_complete_zero_is_scoped_later_observation(self):
        m, f = fixture()
        result = check(encode(m, f))
        self.assertTrue(result['ReaderComplete'])
        self.assertEqual(result['Disposition'], 'LATER_WINDOW_EXHAUSTED_EMPTY')
        self.assertTrue(result['GuestSavedRenderedBytesTransported'])
        for key in ('IndependentGuestIdentityProved', 'ProcessIdentityProved', 'NoBlockProved', 'ProductionAuthorized', 'HardDeadline'):
            self.assertFalse(result[key])

    def test_complete_two_records(self):
        m, f = fixture([xml(), xml(v.END_UTC)])
        result = check(encode(m, f))
        self.assertEqual(result['Metadata']['Diagnostic']['ReadAttempts'], 3)
        self.assertEqual(len(result['RenderedEvents']), 2)
        self.assertEqual(result['Disposition'], 'LATER_WINDOW_COMPLETE')

    def test_dropped_saved_records_with_rehashed_transport_rejected(self):
        # All outer lengths/hashes are recomputed by encode. Only the semantic
        # contradiction between actual capture phases and retained files fails.
        for original, retained in ((1, 0), (2, 0), (2, 1)):
            with self.subTest(original=original, retained=retained):
                m, f = fixture([xml()] * original)
                d = m['Diagnostic']
                d['Records'] = d['Records'][:retained]
                d['CapturedBytes'] = len(xml()) * retained
                f = {name: data for name, data in f.items() if int(name[7:10]) < retained}
                with self.assertRaises(v.EvidenceError):
                    check(encode(m, f))

    def test_complete_missing_or_duplicate_capture_phases_rejected(self):
        for name in ('BatchSize', 'ToXml', 'Capture', 'Save', 'DisposeRecord'):
            for duplicate in (False, True):
                with self.subTest(phase=name, duplicate=duplicate):
                    m, f = fixture([xml()])
                    phases = m['Diagnostic']['Phases']
                    index = next(i for i, p in enumerate(phases) if p['Phase'] == name)
                    if duplicate:
                        # Equal-timestamp duplicate keeps monotonic timing valid.
                        extra = dict(phases[index], BeforeMs=phases[index]['AfterMs'])
                        phases.insert(index + 1, extra)
                    else:
                        phases.pop(index)
                    with self.assertRaises(v.EvidenceError):
                        check(encode(m, f))

    def test_complete_reordered_record_or_final_phases_rejected(self):
        for left, right in (('ToXml', 'Save'), ('Capture', 'Save'), ('Save', 'DisposeRecord')):
            with self.subTest(left=left, right=right):
                m, f = fixture([xml()])
                # Change phase labels rather than timestamps: ordering is the
                # violated invariant, while counts and timing remain valid.
                for phase in m['Diagnostic']['Phases']:
                    if phase['Phase'] == left:
                        phase['Phase'] = right
                    elif phase['Phase'] == right:
                        phase['Phase'] = left
                with self.assertRaises(v.EvidenceError):
                    check(encode(m, f))
        m, f = fixture([xml()])
        m['Diagnostic']['Phases'][-3]['Phase'] = 'DisposeReader'
        m['Diagnostic']['Phases'][-1]['Phase'] = 'DisposeRecord'
        with self.assertRaises(v.EvidenceError):
            check(encode(m, f))

    def test_exhausted_attempt_relation_also_binds_incomplete_exports(self):
        m, f = fixture([xml(), xml()])
        d = m['Diagnostic']
        d.update(Complete=False, CleanupErrors=[error('DisposeReader')], CapturedBytes=len(xml()))
        d['Records'].pop()
        f.pop('record-001.xml')
        with self.assertRaises(v.EvidenceError):
            check(encode(m, f))

    def test_partial_primary_failures_remain_recorded_unavailable(self):
        cases = {
            'Create': ['Create'],
            'BatchSize': ['Create', 'BatchSize', 'DisposeReader'],
            'Read': ['Create', 'BatchSize', 'Read', 'DisposeReader'],
            'ToXml': ['Create', 'BatchSize', 'Read', 'ToXml', 'DisposeRecord', 'DisposeReader'],
            'Capture': ['Create', 'BatchSize', 'Read', 'ToXml', 'Capture', 'DisposeRecord', 'DisposeReader'],
            'Save': ['Create', 'BatchSize', 'Read', 'ToXml', 'Capture', 'Save', 'DisposeRecord', 'DisposeReader'],
        }
        for failed, names in cases.items():
            with self.subTest(phase=failed):
                m, f = fixture()
                d = m['Diagnostic']
                d.update(ReaderCreated=failed != 'Create', BatchSize=None if failed in ('Create', 'BatchSize') else 64,
                         Exhausted=False, Complete=False, ReadExceptionObserved=failed == 'Read',
                         ExceptionPhase=failed, PrimaryError=error(failed))
                replace_phases(d, names)
                result = check(encode(m, f))
                self.assertTrue(result['DiagnosticEvidenceRecorded'])
                self.assertFalse(result['ReaderComplete'])
                self.assertEqual(result['Availability'], 'Unavailable')
                self.assertEqual(result['Metadata']['Diagnostic']['ExceptionPhase'], failed)

    def test_partial_cleanup_failures_preserve_saved_records(self):
        for failed in ('DisposeRecord', 'DisposeReader', 'Clock'):
            with self.subTest(phase=failed):
                m, f = fixture([xml()])
                d = m['Diagnostic']
                d.update(Complete=False, CleanupErrors=[error(failed)])
                if failed == 'DisposeRecord':
                    # A failed record disposal stops the loop before null Read.
                    d['Exhausted'] = False
                    replace_phases(d, ['Create', 'BatchSize', 'Read', 'ToXml', 'Capture', 'Save',
                                       'DisposeRecord', 'DisposeReader'])
                result = check(encode(m, f))
                self.assertFalse(result['ReaderComplete'])
                self.assertEqual(len(result['RenderedEvents']), 1)
                self.assertEqual(result['Metadata']['Diagnostic']['CleanupErrors'][0]['Phase'], failed)

    def test_partial_phase_budget_overruns_do_not_require_complete_trace(self):
        for overrun, names in (
                ('Create', ['Create', 'DisposeReader']),
                ('BatchSize', ['Create', 'BatchSize', 'DisposeReader']),
                ('Read', ['Create', 'BatchSize', 'Read', 'DisposeRecord', 'DisposeReader']),
                ('ToXml', ['Create', 'BatchSize', 'Read', 'ToXml', 'DisposeRecord', 'DisposeReader']),
                ('Capture', ['Create', 'BatchSize', 'Read', 'ToXml', 'Capture', 'DisposeRecord', 'DisposeReader'])):
            with self.subTest(phase=overrun):
                m, f = fixture()
                d = m['Diagnostic']
                d.update(BatchSize=None if overrun in ('Create', 'BatchSize') else 64,
                         Exhausted=False, Complete=False, TotalBudgetExceeded=True)
                replace_phases(d, names)
                index = names.index(overrun)
                d['Phases'][index]['AfterMs'] = 3001
                for offset, phase in enumerate(d['Phases'][index+1:], 1):
                    phase.update(BeforeMs=3000+offset, AfterMs=3001+offset)
                d['ElapsedMs'] = d['Phases'][-1]['AfterMs']
                if overrun == 'Read':
                    d['FirstReadFinishedElapsedMs'] = 3001
                result = check(encode(m, f))
                self.assertFalse(result['ReaderComplete'])
                self.assertEqual(result['Availability'], 'Unavailable')
                self.assertIsNone(result['Metadata']['Diagnostic']['PrimaryError'])

    def test_exception_is_unavailable_and_preserves_earlier_bytes(self):
        for items in ([], [xml()]):
            with self.subTest(records=len(items)):
                m, f = fixture(items, True)
                result = check(encode(m, f))
                self.assertTrue(result['DiagnosticEvidenceRecorded'])
                self.assertFalse(result['ReaderComplete'])
                self.assertEqual(result['Availability'], 'Unavailable')
                self.assertEqual(result['Disposition'], 'READER_INCOMPLETE')
                self.assertEqual(len(result['RenderedEvents']), len(items))
                entry = result['Metadata']['Diagnostic']['PrimaryError']['Chain'][0]
                self.assertIsNone(entry['NativeErrorCode'])

    def test_public_error_and_availability_guards(self):
        m, f = fixture([], True)
        bads = []
        for key, value in [('NativeErrorCode', 1460), ('HResultHex', '0x000005B4'), ('Message', 'x'*1025), ('HResult', True)]:
            bad = copy.deepcopy(m)
            bad['Diagnostic']['PrimaryError']['Chain'][0][key] = value
            bads.append(bad)
        bad = copy.deepcopy(m); bad['Diagnostic']['PrimaryError']['Chain'] *= 9; bads.append(bad)
        for bad in bads:
            with self.subTest(bad=bad['Diagnostic']['PrimaryError']), self.assertRaises(v.EvidenceError):
                check(encode(bad, f))
        m['Diagnostic']['PrimaryError']['Chain'][0].update(NativeErrorCodeAvailable=True, NativeErrorCode=1460)
        self.assertFalse(check(encode(m, f))['ReaderComplete'])

    def test_reported_malformed_is_failed_evidence_unreported_rejected(self):
        raw = xml().replace(b'EventID>5157', b'EventID>5156')
        m, f = fixture([raw])
        with self.assertRaises(v.EvidenceError):
            check(encode(m, f))
        m['Diagnostic'].update(Complete=False, Malformed=True)
        m['Diagnostic']['Records'][0]['ValidationErrors'] = ['XML_IDENTITY']
        r = check(encode(m, f))
        self.assertIsNone(r['RenderedEvents'][0])
        self.assertFalse(r['ReaderComplete'])

    def test_closed_unknown_and_types(self):
        m, f = fixture([xml()])
        changes = [([], 'Unknown', 1), (['Diagnostic'], 'Unknown', True), (['Window'], 'Unknown', ''),
                   (['Provenance'], 'Unknown', ''), (['GuestBefore'], 'Unknown', ''),
                   (['Diagnostic', 'Runtime'], 'Unknown', ''), (['Diagnostic', 'Settings'], 'Unknown', 0),
                   (['Diagnostic'], 'ReadAttempts', True), (['Diagnostic'], 'ElapsedMs', 1.0),
                   (['Diagnostic'], 'Complete', 1), (['GuestBefore'], 'PhysicalNICs', False),
                   (['Window'], 'StartFileTime', int(v.START)), (['Window'], 'ReverseDirection', 0),
                   (['Window'], 'StartFileTime', '134383241287479680'), (['Window'], 'XPath', '*'),
                   (['Window'], 'TolerateQueryErrors', True), (['Diagnostic', 'Settings'], 'BatchSizeChanged', True),
                   (['Provenance'], 'ProcessIdentityProved', True), (['Provenance'], 'GuestSavedRenderedBytesTransported', True),
                   (['Diagnostic', 'Records', 0], 'Unknown', ''), (['Diagnostic', 'Records', 0], 'Length', True),
                   (['Diagnostic', 'Records', 0], 'RawSha256', None), (['Diagnostic', 'Records', 0], 'OriginalLength', 0)]
        for path, key, value in changes:
            bad = copy.deepcopy(m)
            node = bad
            for part in path:
                node = node[part]
            node[key] = value
            with self.subTest(path=path, key=key, value=value), self.assertRaises(v.EvidenceError):
                check(encode(bad, f))

    def test_duplicate_json_and_string_reserialization(self):
        m, f = fixture()
        raw = encode(m, f)
        duplicate = raw.replace(b'"Schema":', b'"Schema":"x","Schema":', 1)
        for data in (duplicate, json.dumps(raw.decode()).encode(), b'\xef\xbb\xbf'+raw, b'\xff', b'{}', b'NaN'):
            with self.subTest(data=data[:20]), self.assertRaises(v.EvidenceError):
                check(data)
        meta = json.dumps(m, separators=(',', ':')).encode()
        for bad in (meta.replace(b'"Nonce":', b'"Nonce":"x","Nonce":', 1), json.dumps(meta.decode()).encode()):
            with self.assertRaises(v.EvidenceError):
                check(encode(m, f, bad))

    def test_wrong_bindings_or_v1_schema_rejected(self):
        m, f = fixture()
        for key, value in [('Nonce', 'b'*32), ('SourceSha256', 'B'*64), ('Schema', 'CNG_A750P0_EXISTING_SECURITY5157_V1')]:
            bad = copy.deepcopy(m); bad[key] = value
            with self.subTest(key=key), self.assertRaises(v.EvidenceError):
                check(encode(bad, f))
        with self.assertRaises(v.EvidenceError):
            v.validate_export(encode(m, f), nonce='x', source_sha256=SOURCE)
        with self.assertRaises(v.EvidenceError):
            v.validate_export(encode(m, f), nonce=NONCE, source_sha256='a'*64)

    def test_file_transport_corruption_missing_extra_duplicate(self):
        m, f = fixture([xml()])
        e = json.loads(encode(m, f))
        variants = []
        for key, value in [('Length', len(xml())+1), ('Length', True), ('Sha256', 'B'*64),
                           ('Base64', '!!!!'), ('Base64', e['Files'][0]['Base64']+'\n'), ('Unknown', 1),
                           ('Name', '../record-000.xml'), ('Name', 'record-064.xml'), ('Name', 'C:\\x.xml')]:
            bad = copy.deepcopy(e); bad['Files'][0][key] = value; variants.append(bad)
        bad = copy.deepcopy(e); bad['Files'][0]['Base64'] = base64.b64encode(xml()+b'X').decode(); variants.append(bad)
        bad = copy.deepcopy(e); bad['Files'] = bad['Files'][1:]; variants.append(bad)
        bad = copy.deepcopy(e); bad['Files'].pop(); variants.append(bad)
        bad = copy.deepcopy(e); bad['Files'].append(bad['Files'][0]); variants.append(bad)
        bad = copy.deepcopy(e); bad['Files'] *= 34; variants.append(bad)
        bad = copy.deepcopy(e); bad['Unknown'] = True; variants.append(bad)
        for index, variant in enumerate(variants):
            with self.subTest(index=index), self.assertRaises(v.EvidenceError):
                check(json.dumps(variant).encode())
        with self.assertRaises(v.EvidenceError):
            check(b' '* (v.MAX_ENVELOPE+1))
        with self.assertRaises(v.EvidenceError):
            check(encode(m, f, b' '* (v.MAX_METADATA+1)))

    def test_timing_semantics_and_guards(self):
        m, f = fixture()
        changes = [(['Diagnostic'], 'ReadExceptionObserved', True), (['Diagnostic'], 'ReadAttempts', 2),
                   (['Diagnostic'], 'TotalBudgetExceeded', True), (['Diagnostic'], 'FirstReadStartedElapsedMs', 3000),
                   (['Diagnostic'], 'RequestedReadTimeoutMs', [250]), (['Diagnostic'], 'Exhausted', False),
                   (['Diagnostic'], 'BatchSize', None), (['Diagnostic'], 'CapturedBytes', 1),
                   (['GuestBefore'], 'Sid', 'other'), (['GuestBefore'], 'PhysicalNICs', 1),
                   (['GuestAfter'], 'PhysicalNICs', 1), ([], 'SourceUnchanged', False),
                   ([], 'PostGuestGuardPassed', False)]
        for path, key, value in changes:
            bad = copy.deepcopy(m); node = bad
            for part in path:
                node = node[part]
            node[key] = value
            with self.subTest(path=path, key=key), self.assertRaises(v.EvidenceError):
                check(encode(bad, f))
        # A post guard or source recheck failure is exportable with explicit cleanup error.
        for phase in ('PostGuestGuard', 'SourceRecheck'):
            bad = copy.deepcopy(m)
            bad['Diagnostic'].update(Complete=False, CleanupErrors=[error(phase)])
            if phase == 'PostGuestGuard':
                bad.update(GuestAfter=None, PostGuestGuardPassed=False)
            else:
                bad['SourceUnchanged'] = False
            self.assertFalse(check(encode(bad, f))['ReaderComplete'])

    def test_budget_overrun_distinct_from_exception(self):
        m, f = fixture()
        d = m['Diagnostic']
        d.update(Complete=False, Exhausted=False, TotalBudgetExceeded=True, ElapsedMs=3002,
                 FirstReadFinishedElapsedMs=3001)
        d['Phases'][-2]['AfterMs'] = 3001
        d['Phases'][-1].update(BeforeMs=3001, AfterMs=3002)
        result = check(encode(m, f))
        self.assertFalse(result['ReaderComplete'])
        self.assertFalse(result['Metadata']['Diagnostic']['ReadExceptionObserved'])
        self.assertIsNone(result['Metadata']['Diagnostic']['PrimaryError'])
        d['Exhausted'] = True
        with self.assertRaises(v.EvidenceError):
            check(encode(m, f))

    def test_export_overrun_prevents_complete_without_rewriting_metadata(self):
        m, f = fixture([xml()])
        envelope = json.loads(encode(m, f))
        envelope['Finalization'].update(ObservedElapsedMs=3001, TotalBudgetExceeded=True, ReaderCompleteAfterExport=False)
        result = check(json.dumps(envelope).encode())
        self.assertTrue(result['Metadata']['Diagnostic']['Complete'])
        self.assertFalse(result['ReaderComplete'])
        self.assertEqual(result['Availability'], 'Unavailable')
        envelope['Finalization']['ReaderCompleteAfterExport'] = True
        with self.assertRaises(v.EvidenceError):
            check(json.dumps(envelope).encode())
        envelope['Finalization'].update(ObservedElapsedMs=True, ReaderCompleteAfterExport=False)
        with self.assertRaises(v.EvidenceError):
            check(json.dumps(envelope).encode())

    def test_prefix_truncation_and_scalar_guard(self):
        m, f = fixture([b'a'])
        d = m['Diagnostic']; d.update(Complete=False, Exhausted=False, Truncated=True)
        d['Records'][0].update(OriginalLength=100, Truncated=True, RawSha256=None)
        self.assertFalse(check(encode(m, f))['ReaderComplete'])
        d['Records'][0].update(Length=1, Sha256=v.sha(b'\xf0'))
        f['record-000.xml'] = b'\xf0'
        with self.assertRaises(v.EvidenceError):
            check(encode(m, f))

    def test_materialize_and_reparse_rejection(self):
        m, f = fixture([xml()]); raw = encode(m, f)
        with tempfile.TemporaryDirectory(prefix='security5157-reader-v2-guest-') as temp:
            root = Path(temp)
            destination = root / 'new'
            r = v.materialize_export(raw, destination, nonce=NONCE, source_sha256=SOURCE)
            self.assertTrue(r['GuestSavedRenderedBytesTransported'])
            self.assertEqual((destination/'record-000.xml').read_bytes(), xml())
            self.assertEqual({p.name for p in destination.iterdir()}, {'metadata.json', 'record-000.xml'})
            with self.assertRaises(v.EvidenceError):
                v.materialize_export(raw, destination, nonce=NONCE, source_sha256=SOURCE)
            link = root/'link'; link.symlink_to(destination, target_is_directory=True)
            with self.assertRaises(v.EvidenceError):
                v.materialize_export(raw, link/'out', nonce=NONCE, source_sha256=SOURCE)
            with mock.patch.object(v, 'validate_export', wraps=v.validate_export) as validator:
                with self.assertRaises(v.EvidenceError):
                    v.materialize_export(b'bad', root/'never', nonce=NONCE, source_sha256=SOURCE)
                self.assertEqual(validator.call_count, 1)
                self.assertFalse((root/'never').exists())

    def test_no_live_api_imports_or_v1_adapter(self):
        import ast
        tree = ast.parse(Path(v.__file__).read_text())
        imports = [n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)]
        imports += [alias.name for n in ast.walk(tree) if isinstance(n, ast.Import) for alias in n.names]
        self.assertFalse({'subprocess', 'socket', 'ctypes', 'win32evtlog', 'a750p0_security5157_correlation'} & set(imports))

    def test_optional_actual_powershell_fake_fixture(self):
        path = os.environ.get('CNG_S5157_V2_FAKE_FIXTURE')
        if not path:
            self.skipTest('set CNG_S5157_V2_FAKE_FIXTURE to saved fake-only PS envelope for parity')
        result = check(Path(path).read_bytes())
        self.assertTrue(result['ReaderComplete'])
        self.assertEqual(len(result['RenderedEvents']), 1)


if __name__ == '__main__':
    unittest.main(verbosity=2)

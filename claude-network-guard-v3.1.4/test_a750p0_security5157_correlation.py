"""Constructed XML and metadata only; no log, VM, network or WFP access."""
import contextlib
import copy
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from xml.sax.saxutils import escape

import a750p0_security5157_correlation as review

START = review.utc_filetime('2026-11-04T12:00:00.0000000Z')
APP = r'\device\harddiskvolume4\users\kleecat\appdata\local\cng-probe\target.exe'
FIELDS = {'ProcessID': '0xA70', 'Application': APP, 'Direction': '%%14593',
          'SourceAddress': '127.0.0.1', 'SourcePort': '49669', 'DestAddress': '127.0.0.1',
          'DestPort': '7898', 'Protocol': '17', 'FilterRTID': '67501', 'LayerRTID': '48'}


def xml(fields=None, stamp=None, record_id='123', execution='999999', computer='DESKTOP-PKUS0NG'):
    fields = FIELDS if fields is None else fields
    data = ''.join('<Data Name="'+name+'">'+escape(value)+'</Data>' for name, value in fields.items())
    return ('<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
            '<Provider Name="Microsoft-Windows-Security-Auditing" Guid="{54849625-5478-4994-A5BA-3E3B0328C30D}"/>'
            '<EventID>5157</EventID><TimeCreated SystemTime="'+(stamp or review.filetime_utc(START+50))+'"/>'
            '<EventRecordID>'+record_id+'</EventRecordID><Execution ProcessID="'+execution+'"/>'
            '<Channel>Security</Channel><Computer>'+computer+'</Computer></System>'
            '<EventData>'+data+'</EventData></Event>')


def raw_record(text):
    encoded = text.encode('utf-8')
    digest = hashlib.sha256(encoded).hexdigest().upper()
    return {'RawXml': text, 'RawBytes': len(encoded), 'CapturedBytes': len(encoded),
            'CapturedSha256': digest, 'RawSha256': digest, 'RawComplete': True,
            'RawTruncated': False, 'WindowMatches': True,
            # Deliberately false parsed values: reviewers must reparse the XML.
            'Parsed': {'Fields': {'ProcessID': {'Parsed': 999999}}, 'SchemaValid': False}}


def guest(utc=START+1000):
    return {'Manufacturer': 'Microsoft Corporation', 'Model': 'Virtual Machine',
            'ComputerName': 'DESKTOP-PKUS0NG', 'Build': '26300', 'TimeZone': 'China Standard Time',
            'PhysicalNICs': 0, 'IsAdministrator': True, 'Utc': review.filetime_utc(utc)}


def reader(texts=None):
    texts = [xml()] if texts is None else texts
    start_utc, end_utc = review.filetime_utc(START), review.filetime_utc(START+100)
    rows = [raw_record(text) for text in texts]
    return {'Schema': 'CNG_A750P0_EXISTING_SECURITY5157_V1', 'Complete': True, 'Exhausted': True,
            'ReaderCreateAttempted': True, 'ReaderCreated': True, 'PostGuestGuardPassed': True,
            'Truncated': False, 'TimedOut': False, 'Malformed': False, 'AuditPolicyChanged': False,
            'AuditEnabledByReader': False, 'ProcessIdentityProved': False, 'NoBlockProved': False,
            'ProductionAuthorized': False, 'PrimaryError': None, 'CleanupErrors': [], 'ElapsedMs': 10,
            'GuardBefore': guest(), 'GuardAfter': guest(START+2000),
            'Window': {'StartFileTime': START, 'EndFileTime': START+100,
                       'StartUtc': start_utc, 'EndUtc': end_utc,
                       'XPath': "*[System[(EventID=5157) and TimeCreated[@SystemTime >= '"+start_utc+"' and @SystemTime <= '"+end_utc+"']]]"},
            'ReadAttempts': len(rows)+1, 'CapturedBytes': sum(row['CapturedBytes'] for row in rows),
            'Records': rows}


def expected(**changes):
    row = {'invocation': 14, 'pid': 2672, 'created_filetime': START-100,
           'started_filetime': START+1, 'finished_filetime': START+99,
           'app_id_utf16le_hex': (APP+'\0').encode('utf-16-le').hex().upper(),
           'filter_id': 67501, 'layer_id': 48, 'protocol': 17, 'local_address': '127.0.0.1',
           'local_port': 49669, 'remote_address': '127.0.0.1', 'remote_port': 7898}
    row.update(changes)
    return row


class CorrelationTests(unittest.TestCase):
    def correlate(self, evidence=None, probes=None):
        return review.correlate(reader() if evidence is None else evidence,
                                [expected()] if probes is None else probes)

    def test_exact_eventdata_pid_and_tuple_with_false_parsed_summary(self):
        result = self.correlate()
        self.assertTrue(result['reader_complete'])
        self.assertEqual(result['admission_errors'], [])
        case = result['cases'][0]
        self.assertEqual(case['code'], 'Matched')
        self.assertEqual(case['event_indices'], [0])
        self.assertEqual(case['event_record_ids'], [123])
        self.assertTrue(case['pid_and_time_metadata_matched'])
        for key in ('process_identity_proved', 'production_authorized', 'strict_verdict_changed',
                    'no_block_proved', 'input_authenticity_proved'):
            self.assertIs(result[key], False)
        self.assertIs(case['scope_attribution_proved'], False)

    def test_system_execution_pid_is_ignored(self):
        self.assertEqual(self.correlate(reader([xml(execution='1')]))['cases'][0]['code'], 'Matched')
        wrong = {**FIELDS, 'ProcessID': '999999'}
        self.assertEqual(self.correlate(reader([xml(wrong, execution='2672')]))['cases'][0]['code'], 'Missing')
        without = dict(FIELDS); del without['ProcessID']
        self.assertEqual(self.correlate(reader([xml(without, execution='2672')]))['cases'][0]['code'], 'Missing')

    def test_decimal_hex_and_case_normalization(self):
        for value in ('2672', '0xA70', '0Xa70', '0x00000A70'):
            with self.subTest(value=value):
                changed = {**FIELDS, 'ProcessID': value, 'Application': APP.upper()}
                self.assertEqual(self.correlate(reader([xml(changed)]))['cases'][0]['code'], 'Matched')
        without_null = expected(app_id_utf16le_hex=APP.encode('utf-16-le').hex())
        self.assertEqual(self.correlate(probes=[without_null])['cases'][0]['code'], 'Matched')

    def test_every_candidate_component_is_required(self):
        changes = {'ProcessID': '2673', 'Application': APP+'x', 'Direction': '%%14592',
                   'SourceAddress': '127.0.0.2', 'SourcePort': '49670', 'DestAddress': '127.0.0.2',
                   'DestPort': '7899', 'Protocol': '6', 'FilterRTID': '67502', 'LayerRTID': '50'}
        for name, value in changes.items():
            with self.subTest(field=name):
                self.assertEqual(self.correlate(reader([xml({**FIELDS, name: value})]))['cases'][0]['code'], 'Missing')
        for name in review.EVENT_FIELDS:
            with self.subTest(missing=name):
                fields = dict(FIELDS); del fields[name]
                self.assertEqual(self.correlate(reader([xml(fields)]))['cases'][0]['code'], 'Missing')

    def test_event_must_be_inside_actual_probe_window(self):
        for offset in (0, 100):
            self.assertEqual(self.correlate(reader([xml(stamp=review.filetime_utc(START+offset))]))['cases'][0]['code'], 'Missing')
        for offset in (1, 99):
            self.assertEqual(self.correlate(reader([xml(stamp=review.filetime_utc(START+offset))]))['cases'][0]['code'], 'Matched')
        outside = self.correlate(reader([xml(stamp=review.filetime_utc(START-1))]))
        self.assertEqual(outside['cases'][0]['code'], 'Unavailable')

    def test_empty_exhausted_log_is_missing_not_no_block(self):
        result = self.correlate(reader([]))
        self.assertTrue(result['reader_complete'])
        self.assertEqual(result['cases'][0]['code'], 'Missing')
        self.assertFalse(result['no_block_proved'])

    def test_duplicate_candidates_are_not_deduplicated(self):
        for texts in ([xml(), xml()], [xml(), xml(record_id='124')]):
            result = self.correlate(reader(texts))
            self.assertEqual(result['cases'][0]['code'], 'Ambiguous')
            self.assertEqual(result['cases'][0]['matches'], 2)
            self.assertFalse(result['all_metadata_matched'])

    def test_multiple_probes_require_independent_unique_candidates(self):
        fields6 = {**FIELDS, 'ProcessID': '3000', 'SourceAddress': '::1', 'SourcePort': '49671',
                   'DestAddress': '::1', 'FilterRTID': '67502', 'LayerRTID': '50'}
        probe6 = expected(invocation=18, pid=3000, created_filetime=START+60,
                          started_filetime=START+70, finished_filetime=START+90,
                          local_address='::1', remote_address='::1', local_port=49671,
                          filter_id=67502, layer_id=50)
        evidence = reader([xml(), xml(fields6, stamp=review.filetime_utc(START+80), record_id='124')])
        result = self.correlate(evidence, [expected(finished_filetime=START+60), probe6])
        self.assertTrue(result['all_metadata_matched'])
        self.assertEqual([row['event_indices'] for row in result['cases']], [[0], [1]])
        shared = expected(invocation=18, created_filetime=START-90)
        result = self.correlate(probes=[expected(), shared])
        self.assertEqual([row['code'] for row in result['cases']], ['Ambiguous', 'Ambiguous'])
        self.assertTrue(all(not row['pid_and_time_metadata_matched'] for row in result['cases']))

    def test_missing_required_reader_members_are_unavailable(self):
        for key in reader():
            with self.subTest(key=key):
                evidence = reader(); del evidence[key]
                self.assertEqual(self.correlate(evidence)['cases'][0]['code'], 'Unavailable')

    def test_tcp_wildcard_is_unavailable(self):
        evidence = reader([xml({**FIELDS, 'Protocol': '6', 'SourceAddress': '0.0.0.0'})])
        result = self.correlate(evidence, [expected(protocol=6, local_address='0.0.0.0')])
        self.assertEqual(result['cases'][0]['code'], 'Unavailable')
        self.assertEqual(result['cases'][0]['reason'], 'WILDCARD_ADDRESS_UNAVAILABLE')

    def test_ipv6_address_spelling_and_family(self):
        fields = {**FIELDS, 'SourceAddress': '0:0:0:0:0:0:0:1', 'DestAddress': '::1', 'LayerRTID': '50'}
        probe = expected(local_address='::1', remote_address='::1', layer_id=50)
        result = self.correlate(reader([xml(fields)]), [probe])
        self.assertEqual(result['cases'][0]['code'], 'Matched')
        self.assertFalse(result['cases'][0]['scope_attribution_proved'])
        fields['SourceAddress'] = '1::1'
        self.assertEqual(self.correlate(reader([xml(fields)]), [probe])['cases'][0]['code'], 'Missing')
        fields['SourceAddress'] = '::1%0'
        self.assertEqual(self.correlate(reader([xml(fields)]), [probe])['cases'][0]['code'], 'Unavailable')

    def test_invalid_reader_state_never_admits_a_candidate(self):
        for key in ('Complete', 'Exhausted', 'ReaderCreateAttempted', 'ReaderCreated', 'PostGuestGuardPassed'):
            for value in (False, 1, None, 'true'):
                with self.subTest(key=key, value=value):
                    evidence = reader(); evidence[key] = value
                    self.assertEqual(self.correlate(evidence)['cases'][0]['code'], 'Unavailable')
        for key in ('Truncated', 'TimedOut', 'Malformed', 'AuditPolicyChanged', 'AuditEnabledByReader',
                    'ProcessIdentityProved', 'NoBlockProved', 'ProductionAuthorized'):
            for value in (True, 0, None, 'false'):
                with self.subTest(key=key, value=value):
                    evidence = reader(); evidence[key] = value
                    self.assertEqual(self.correlate(evidence)['cases'][0]['code'], 'Unavailable')
        for key, value in (('PrimaryError', 'failure'), ('CleanupErrors', ['dispose']), ('CleanupErrors', None),
                           ('ElapsedMs', 3000), ('ElapsedMs', True), ('ElapsedMs', -1),
                           ('ReadAttempts', 1), ('ReadAttempts', True), ('CapturedBytes', 0),
                           ('Schema', 'OTHER')):
            with self.subTest(key=key):
                evidence = reader(); evidence[key] = value
                self.assertEqual(self.correlate(evidence)['cases'][0]['code'], 'Unavailable')

    def test_raw_lengths_hashes_and_completeness_are_rechecked(self):
        changes = [('RawBytes', 1), ('CapturedBytes', 1), ('RawBytes', True),
                   ('CapturedSha256', '0'*64), ('RawSha256', None), ('RawComplete', False),
                   ('RawTruncated', True), ('WindowMatches', False), ('RawXml', '\ud800')]
        for key, value in changes:
            with self.subTest(key=key):
                evidence = reader(); evidence['Records'][0][key] = value
                self.assertEqual(self.correlate(evidence)['cases'][0]['code'], 'Unavailable')
        evidence = reader(); evidence['Records'] = [raw_record(xml())]*64
        evidence['ReadAttempts'] = 65
        self.assertEqual(self.correlate(evidence)['cases'][0]['code'], 'Unavailable')

    def test_exact_guest_guards_and_window_binding(self):
        for stage in ('GuardBefore', 'GuardAfter'):
            for key, value in (('PhysicalNICs', 1), ('PhysicalNICs', False), ('IsAdministrator', 1),
                               ('Build', 26300), ('ComputerName', 'OTHER'), ('Model', 'Host'),
                               ('Manufacturer', 'Other'), ('TimeZone', 'UTC'), ('Utc', 'bad')):
                with self.subTest(stage=stage, key=key):
                    evidence = reader(); evidence[stage][key] = value
                    self.assertEqual(self.correlate(evidence)['cases'][0]['code'], 'Unavailable')
        evidence = reader(); evidence['GuardAfter']['Utc'] = review.filetime_utc(START+999)
        self.assertEqual(self.correlate(evidence)['cases'][0]['code'], 'Unavailable')
        for key in ('XPath', 'StartUtc', 'EndUtc'):
            evidence = reader(); evidence['Window'][key] += 'x'
            self.assertEqual(self.correlate(evidence)['cases'][0]['code'], 'Unavailable')
        evidence = reader(); evidence['Window']['StartFileTime'] = True
        self.assertEqual(self.correlate(evidence)['cases'][0]['code'], 'Unavailable')
        evidence = reader(); evidence['GuardBefore']['Utc'] = review.filetime_utc(START+99)
        self.assertEqual(self.correlate(evidence)['cases'][0]['code'], 'Unavailable')
        probe = expected(started_filetime=START-1)
        self.assertEqual(self.correlate(probes=[probe])['cases'][0]['reason'], 'PROBE_WINDOW_NOT_COVERED')

    def test_xml_identity_namespace_dtd_and_duplicates(self):
        base = xml()
        bad = [base.replace('5157', '5156'), base.replace('Security-Auditing', 'Other'),
               base.replace('54849625', '54849626'), base.replace('<Channel>Security', '<Channel>Other'),
               base.replace('DESKTOP-PKUS0NG', 'OTHER'), base.replace('xmlns="http:', 'xmlns="https:'),
               base.replace('<EventID>5157</EventID>', '<EventID>5157</EventID><EventID>5157</EventID>'),
               base.replace('</System>', '<TimeCreated SystemTime="2026-11-04T12:00:00Z"/></System>'),
               base.replace('</EventData>', '<Data Name="ProcessID">2672</Data></EventData>'),
               base.replace('</EventData>', '<Data Name="X">x</Data><Data Name="X">y</Data></EventData>'),
               base.replace('<EventData>', '<EventData><Data Name="X"><Child/></Data>'),
               '<!DOCTYPE Event [<!ENTITY x "expanded">]>'+base,
               base.replace('</EventData>', '</EventData><EventData/>'),
               base.replace('<EventRecordID>123', '<EventRecordID>0'),
               base[:100], base+'\0']
        for text in bad:
            with self.subTest(text=text[:80]):
                self.assertEqual(self.correlate(reader([text]))['cases'][0]['code'], 'Unavailable')

    def test_invalid_event_numbers_are_not_coerced(self):
        for name, values in {'ProcessID': ('0x100000000', '-1', '+2672', '02672', ' 2672', '1.0'),
                             'SourcePort': ('65536', '-1', '0xC205'),
                             'Protocol': ('256', '17.0'), 'FilterRTID': (str(1 << 64),),
                             'Direction': ('OUT',)}.items():
            for value in values:
                with self.subTest(name=name, value=value):
                    self.assertEqual(self.correlate(reader([xml({**FIELDS, name: value})]))['cases'][0]['code'], 'Unavailable')

    def test_expected_description_types_and_bounds(self):
        changes = [('pid', True), ('pid', 0), ('pid', 1 << 32), ('invocation', -1), ('invocation', 30),
                   ('created_filetime', START+2), ('started_filetime', START+100),
                   ('finished_filetime', START+600000002), ('filter_id', 0), ('layer_id', 65536),
                   ('protocol', 1), ('local_port', 0), ('remote_port', 65536),
                   ('local_address', '::1'), ('local_address', '127.000.0.1'),
                   ('app_id_utf16le_hex', '00'), ('app_id_utf16le_hex', 'GG'),
                   ('app_id_utf16le_hex', b'abc'),
                   ('app_id_utf16le_hex', (APP+'\0\0').encode('utf-16-le').hex()),
                   ('app_id_utf16le_hex', r'C:\target.exe'.encode('utf-16-le').hex()),
                   ('app_id_utf16le_hex', r'\device\volume\a\..\target.exe'.encode('utf-16-le').hex())]
        for key, value in changes:
            with self.subTest(key=key, value=value), self.assertRaises(review.EvidenceError):
                self.correlate(probes=[expected(**{key: value})])
        for rows in ([], {}, [expected()]*2):
            with self.assertRaises(review.EvidenceError):
                self.correlate(probes=rows)
        bad = expected(); bad['extra'] = 1
        with self.assertRaises(review.EvidenceError):
            self.correlate(probes=[bad])

    def test_exact_time_resolution_and_leap_dates(self):
        for raw in ('2026-11-04T12:00:00Z', '2026-11-04T12:00:00.0000000Z', '2026-11-04T12:00:00.000000000Z'):
            self.assertEqual(review.utc_filetime(raw), START)
        value = review.utc_filetime('2024-02-29T23:59:59.1234567Z')
        self.assertEqual(review.filetime_utc(value), '2024-02-29T23:59:59.1234567Z')
        self.assertEqual(review.filetime_utc(review.MAX_FILETIME), '9999-12-31T23:59:59.9999999Z')
        for raw in ('2026-02-29T00:00:00Z', '2026-11-04T12:00:00.000000001Z',
                    '2026-11-04T12:00:00+00:00', '1600-01-01T00:00:00Z'):
            with self.assertRaises(review.EvidenceError):
                review.utc_filetime(raw)

    def test_cli_reads_only_and_emits_report(self):
        with tempfile.TemporaryDirectory() as name:
            path = Path(name) / 'input.json'
            path.write_text(json.dumps({'reader': reader(), 'expected': [expected()]}))
            before = path.read_bytes()
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(review.main([str(path)]), 0)
            self.assertEqual(path.read_bytes(), before)
            self.assertEqual(json.loads(output.getvalue())['cases'][0]['code'], 'Matched')
            self.assertEqual(list(Path(name).iterdir()), [path])

    def test_cli_rejects_duplicate_keys_constants_oversize_and_shapes(self):
        for text in ('{"reader":{},"reader":{},"expected":[]}', '{"reader":NaN,"expected":[]}',
                     '[]', '{"reader":{},"expected":[],"extra":1}'):
            with tempfile.TemporaryDirectory() as name:
                path = Path(name) / 'input.json'; path.write_text(text)
                with contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(review.main([str(path)]), 2)
        with patch.object(review, 'MAX_INPUT_BYTES', 2), tempfile.TemporaryDirectory() as name:
            path = Path(name)/'input.json'; path.write_text('123')
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(review.main([str(path)]), 2)


if __name__ == '__main__':
    unittest.main()

"""Strict offline reader for the exact endpoint snapshot V1 text protocol.

This validates data consistency, not source authenticity, atomicity, process
identity or a deadline. Missing/error snapshots never become an empty table.
"""
from __future__ import annotations
import hashlib
import re

LIMIT = 32768
U32 = (1 << 32) - 1
U64 = (1 << 64) - 1
ZERO = bytes(16)
LOOP4 = bytes([127, 0, 0, 1]) + bytes(12)
LOOP6 = bytes(15) + b"\x01"
HEADER = ('valid atomic expected_pid started_ms finished_ms complete released owned_exactly retained matched truncated malformed reasons').split()
TABLE = ('index attempted calls size_error error shape_error capacity returned reported scanned matched malformed').split()
ROW = ('index table endpoint family protocol local_hex local_scope local_port remote_hex remote_scope remote_port tcp_state owner_pid reasons').split()
END = 'END CNG_ENDPOINT_SNAPSHOT_V1 source_authenticity=0 pid_attribution=0 hard_deadline=0 production=0'


def _fail(reason):
    raise ValueError('ENDPOINT_SNAPSHOT_V1_' + reason)


def _line(text, prefix, keys, wide=()):
    parts = text.split(' ')
    if len(parts) != len(keys) + 1 or parts[0] != prefix:
        _fail('LINE_SHAPE')
    result = {}
    for token, key in zip(parts[1:], keys):
        if not token.startswith(key + '='):
            _fail('FIELD_ORDER_OR_NAME')
        value = token[len(key) + 1:]
        if key.endswith('_hex'):
            if not re.fullmatch('[0-9A-F]{32}', value):
                _fail('ADDRESS_ENCODING')
            result[key] = value
        else:
            if not re.fullmatch('0|[1-9][0-9]{0,19}', value):
                _fail('INTEGER_ENCODING')
            number = int(value)
            if number > (U64 if key in wide else U32):
                _fail('INTEGER_RANGE')
            result[key] = number
    return result


def _valid_row(r):
    v6 = r['table'] in (1, 3)
    tcp = r['table'] < 2
    local = bytes.fromhex(r['local_hex'])
    remote = bytes.fromhex(r['remote_hex'])
    if r['family'] != (6 if v6 else 4) or r['protocol'] != (6 if tcp else 17):
        return False
    if r['local_port'] > 65535 or r['remote_port'] > 65535:
        return False
    if not v6 and (any(local[4:]) or any(remote[4:]) or r['local_scope'] or r['remote_scope']):
        return False
    if tcp:
        return 1 <= r['tcp_state'] <= 12 and (r['tcp_state'] != 2 or
            (remote == ZERO and r['remote_scope'] == 0 and r['remote_port'] == 0))
    return r['tcp_state'] == 0 and remote == ZERO and r['remote_scope'] == 0 and r['remote_port'] == 0


def _relevant(r):
    table = r['table']
    local = bytes.fromhex(r['local_hex'])
    wildcard = local == ZERO
    if not wildcard and local != (LOOP6 if table in (1, 3) else LOOP4):
        return None
    port = r['local_port']
    if table == 0 and port in (7898, 7899):
        return (0 if port == 7898 else 1), wildcard
    if table == 1:
        if port == 7898:
            return 3, wildcard
        return (5, wildcard) if wildcard and port == 7899 else None
    if table in (2, 3) and port == 7898:
        return (2 if table == 2 else 4), wildcard
    return None


def parse(text: str | bytes) -> dict:
    """Parse an entire framed snapshot; reject syntax or contradictory claims.

    Legitimate incomplete snapshots return their raw fields with complete=False.
    The single-line valid=0 alternatives are unavailable, never released.
    """
    if isinstance(text, str):
        try:
            raw = text.encode('ascii')
        except UnicodeEncodeError:
            _fail('NON_ASCII')
    elif isinstance(text, bytes):
        raw = text
    else:
        _fail('INPUT_TYPE')
    if not raw or len(raw) > LIMIT or any(b > 127 for b in raw):
        _fail('SIZE_OR_ASCII')
    # Permit the serializer's LF and Windows stdout's uniform CRLF only.
    normalized = raw.replace(b'\r\n', b'\n')
    if b'\r' in normalized or (b'\r\n' in raw and b'\n' in raw.replace(b'\r\n', b'')):
        _fail('NEWLINES')
    if not normalized.endswith(b'\n'):
        _fail('FINAL_NEWLINE')
    lines = normalized[:-1].decode('ascii').split('\n')
    result = dict(schema='CNG_ENDPOINT_SNAPSHOT_V1', raw_bytes=len(raw),
        raw_sha256=hashlib.sha256(raw).hexdigest().upper(), valid=False,
        unavailable=True, unavailable_reason=None, structure_valid=False,
        complete=False, released=False, owned_exactly=False, only_time_wait=False,
        atomic=False, source_authenticity_proved=False, pid_attribution_proved=False,
        hard_deadline_proved=False, production_authorized=False,
        scalars={}, tables=[], endpoints=[], rows=[])
    if len(lines) == 1:
        for reason in ('INVALID_STRUCTURE', 'OUTPUT_BOUND'):
            if lines[0] == 'CNG_ENDPOINT_SNAPSHOT_V1 valid=0 reason=' + reason:
                result['unavailable_reason'] = reason
                return result
        _fail('UNAVAILABLE_SHAPE')
    h = _line(lines[0], 'CNG_ENDPOINT_SNAPSHOT_V1', HEADER, ('started_ms', 'finished_ms'))
    if h['valid'] != 1 or h['atomic'] != 0 or any(h[k] not in (0, 1) for k in
            ('complete', 'released', 'owned_exactly', 'truncated', 'malformed')):
        _fail('HEADER_FLAGS')
    if h['retained'] > 64 or len(lines) != 11 + h['retained'] or lines[-1] != END:
        _fail('LINE_COUNT_OR_END')
    tables = [_line(lines[i + 1], 'TABLE', TABLE) for i in range(4)]
    endpoints = [_line(lines[i + 5], 'ENDPOINT', ('index', 'exact', 'wildcard')) for i in range(5)]
    rows = [_line(lines[i + 10], 'ROW', ROW) for i in range(h['retained'])]
    if [t['index'] for t in tables] != list(range(4)) or [e['index'] for e in endpoints] != list(range(5)):
        _fail('FIXED_INDEX_ORDER')
    if h['finished_ms'] < h['started_ms'] or h['retained'] > h['matched'] or h['reasons'] > 255:
        _fail('STRUCTURE')
    if bool(h['truncated']) != (h['matched'] > h['retained']) or bool(h['reasons'] & 32) != bool(h['truncated']) or bool(h['reasons'] & 16) != bool(h['malformed']):
        _fail('STRUCTURE_FLAGS')
    exact, wildcard, retained_by_table = [0]*5, [0]*5, [0]*4
    retained_reasons = 0
    last_table = 0
    for index, r in enumerate(rows):
        if r['index'] != index or r['table'] > 3 or r['table'] < last_table:
            _fail('ROW_ORDER_OR_TABLE')
        last_table = r['table']
        relevant = _relevant(r)
        if relevant is None or r['endpoint'] != relevant[0]:
            _fail('ROW_RELEVANCE')
        endpoint, wild = relevant
        reasons = (1 if wild else 0) | (2 if r['table'] < 2 and r['tcp_state'] != 2 else 0)
        reasons |= 4 if h['expected_pid'] and r['owner_pid'] != h['expected_pid'] else 0
        reasons |= 8 if r['table'] in (1, 3) and r['local_scope'] else 0
        reasons |= 16 if not _valid_row(r) else 0
        reasons |= 128 if endpoint == 5 else 0
        if reasons != r['reasons']:
            _fail('ROW_REASONS')
        retained_by_table[r['table']] += 1
        retained_reasons |= reasons
        if endpoint < 5:
            (wildcard if wild else exact)[endpoint] += 1
    if h['reasons'] & retained_reasons != retained_reasons:
        _fail('AGGREGATE_REASONS')
    matched = 0
    for i, t in enumerate(tables):
        if t['attempted'] not in (0, 1) or t['calls'] > 5 or t['malformed'] > t['scanned'] or t['matched'] > t['scanned'] or retained_by_table[i] > t['matched']:
            _fail('TABLE_STRUCTURE')
        if not t['attempted'] and any(t[k] for k in TABLE[2:]):
            _fail('UNATTEMPTED_WITH_DATA')
        if t['malformed'] and not h['malformed']:
            _fail('MALFORMED_AGGREGATE')
        matched += t['matched']
    if not h['reasons'] & 64 and matched != h['matched']:
        _fail('MATCHED_AGGREGATE')
    for i, e in enumerate(endpoints):
        if e['exact'] < exact[i] or e['wildcard'] < wildcard[i] or (not h['truncated'] and (e['exact'] != exact[i] or e['wildcard'] != wildcard[i])):
            _fail('ENDPOINT_AGGREGATE')
    complete = not (h['truncated'] or h['malformed'] or h['reasons'] & 64) and all(
        t['attempted'] and t['calls'] >= 2 and t['size_error'] == 122 and not t['error'] and not t['shape_error']
        and 4 <= t['capacity'] <= 4*1024*1024 and 4 <= t['returned'] <= t['capacity']
        and t['reported'] == t['scanned'] for t in tables)
    released = complete and h['matched'] == 0 and h['reasons'] == 0
    owned = bool(h['expected_pid']) and complete and not h['reasons'] and h['matched'] == 5 and all(e['exact'] == 1 and not e['wildcard'] for e in endpoints)
    if (bool(h['complete']), bool(h['released']), bool(h['owned_exactly'])) != (bool(complete), bool(released), bool(owned)):
        _fail('DECLARED_VERDICT_MISMATCH')
    only_time_wait = complete and h['matched'] > 0 and h['retained'] == h['matched'] and all(
        r['table'] < 2 and r['tcp_state'] == 11 and not r['reasons'] & ~6 for r in rows)
    result.update(valid=True, unavailable=False, structure_valid=True,
        complete=bool(complete), released=bool(released), owned_exactly=bool(owned),
        only_time_wait=bool(only_time_wait), scalars=h, tables=tables,
        endpoints=endpoints, rows=rows)
    return result

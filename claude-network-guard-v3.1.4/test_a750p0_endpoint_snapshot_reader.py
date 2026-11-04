"""Synthetic protocol records only; no table, socket, WFP or VM access."""
import hashlib
import unittest
import a750p0_endpoint_snapshot_reader as reader


def fixture(rows=(), *, expected_pid=42, error=0, missing=False, malformed=False,
            matched_extra=0, overflow=False):
    rows = list(rows)
    by_table = [0]*4
    exact, wild = [0]*5, [0]*5
    aggregate = 16 if malformed else 0
    for i, r in enumerate(rows):
        r = r.copy(); rows[i] = r
        r['index'] = i
        by_table[r['table']] += 1
        if r['endpoint'] < 5:
            (wild if r['reasons'] & 1 else exact)[r['endpoint']] += 1
        aggregate |= r['reasons']
    matched = len(rows) + matched_extra
    truncated = bool(matched_extra)
    if truncated:
        aggregate |= 32
        exact[0] += matched_extra
    if overflow:
        aggregate |= 64
    complete = not (error or missing or malformed or truncated or overflow)
    released = complete and not matched and not aggregate
    owned = complete and expected_pid != 0 and not aggregate and matched == 5 and exact == [1]*5
    h = dict(zip(reader.HEADER, [1, 0, expected_pid, 100, 101, int(complete), int(released), int(owned),
        len(rows), matched, int(truncated), int(malformed), aggregate]))
    def emit(prefix, keys, values):
        return prefix + ' ' + ' '.join(k + '=' + str(values[k]) for k in keys)
    lines = [emit('CNG_ENDPOINT_SNAPSHOT_V1', reader.HEADER, h)]
    for i in range(4):
        values = [i, int(not missing), 0 if missing else 2, 0 if missing else 122,
                  error if i == 0 else 0, 0, 0 if missing else 4096, 0 if missing else 4096,
                  by_table[i] + (matched_extra if i == 0 else 0),
                  by_table[i] + (matched_extra if i == 0 else 0),
                  by_table[i] + (matched_extra if i == 0 else 0),
                  int(malformed and i == 0)]
        lines.append(emit('TABLE', reader.TABLE, dict(zip(reader.TABLE, values))))
    for i in range(5):
        lines.append(f'ENDPOINT index={i} exact={exact[i]} wildcard={wild[i]}')
    lines += [emit('ROW', reader.ROW, r) for r in rows]
    lines.append(reader.END)
    return '\n'.join(lines) + '\n'


def row(table=0, endpoint=0, state=11, owner=0, expected=42, wildcard=False,
        scope=0, bad_family=False):
    v6 = table in (1, 3); tcp = table < 2
    address = reader.LOOP6 if v6 else reader.LOOP4
    local = reader.ZERO if wildcard else address
    reasons = int(wildcard) | (2 if tcp and state != 2 else 0) | (4 if expected and owner != expected else 0)
    reasons |= 8 if v6 and scope else 0
    reasons |= 16 if bad_family else 0
    reasons |= 128 if endpoint == 5 else 0
    return dict(index=0, table=table, endpoint=endpoint, family=8 if bad_family else 6 if v6 else 4,
        protocol=6 if tcp else 17, local_hex=local.hex().upper(), local_scope=scope,
        local_port=7899 if endpoint in (1, 5) else 7898,
        remote_hex=(address if tcp and state != 2 else reader.ZERO).hex().upper(),
        remote_scope=0, remote_port=52000 if tcp and state != 2 else 0,
        tcp_state=state if tcp else 0, owner_pid=owner, reasons=reasons)


class EndpointReaderTests(unittest.TestCase):
    def test_empty_is_complete_and_released_but_never_proves_attribution(self):
        parsed = reader.parse(fixture())
        self.assertTrue(parsed['complete']); self.assertTrue(parsed['released'])
        self.assertFalse(parsed['only_time_wait']); self.assertFalse(parsed['atomic'])
        for name in ('source_authenticity_proved', 'pid_attribution_proved',
                     'hard_deadline_proved', 'production_authorized'):
            self.assertFalse(parsed[name])

    def test_unavailable_is_distinct_from_empty(self):
        for reason in ('INVALID_STRUCTURE', 'OUTPUT_BOUND'):
            value = reader.parse('CNG_ENDPOINT_SNAPSHOT_V1 valid=0 reason=' + reason + '\n')
            self.assertTrue(value['unavailable']); self.assertFalse(value['complete'])
            self.assertFalse(value['released']); self.assertEqual(value['rows'], [])

    def test_time_wait_owner_zero_is_retained(self):
        parsed = reader.parse(fixture([row(), row(1, 3)]))
        self.assertTrue(parsed['complete']); self.assertTrue(parsed['only_time_wait'])
        self.assertFalse(parsed['released']); self.assertEqual(parsed['rows'][0]['owner_pid'], 0)
        self.assertEqual(parsed['scalars']['reasons'], 6)

    def test_every_tcp_state_is_not_released(self):
        for state in range(1, 13):
            with self.subTest(state=state):
                p = reader.parse(fixture([row(state=state)]))
                self.assertTrue(p['complete']); self.assertFalse(p['released'])
                self.assertEqual(p['only_time_wait'], state == 11)

    def test_listen_udp_and_scope_do_not_become_time_wait(self):
        for r in (row(state=2), row(2, 2, 0), row(3, 4, 0), row(1, 3, scope=1),
                  row(wildcard=True), row(1, 5, wildcard=True)):
            with self.subTest(row=r):
                parsed = reader.parse(fixture([r]))
                self.assertTrue(parsed['complete']); self.assertFalse(parsed['only_time_wait'])
                self.assertFalse(parsed['released'])

    def test_owned_five_endpoint_counts(self):
        rows = [row(0, 0, 2, 42), row(0, 1, 2, 42), row(1, 3, 2, 42),
                row(2, 2, 0, 42), row(3, 4, 0, 42)]
        self.assertTrue(reader.parse(fixture(rows))['owned_exactly'])

    def test_legal_incomplete_snapshots_remain_available_and_false(self):
        for text in (fixture(error=5), fixture(missing=True), fixture(overflow=True),
                     fixture([row(bad_family=True)], malformed=True),
                     fixture([row() for _ in range(64)], matched_extra=1)):
            with self.subTest(text=text[:180]):
                p = reader.parse(text)
                self.assertFalse(p['unavailable']); self.assertFalse(p['complete'])
                self.assertFalse(p['released']); self.assertFalse(p['only_time_wait'])

    def test_raw_hash_preserves_uniform_line_endings(self):
        for raw in (fixture().encode(), fixture().replace('\n', '\r\n').encode()):
            p = reader.parse(raw)
            self.assertEqual(p['raw_bytes'], len(raw))
            self.assertEqual(p['raw_sha256'], hashlib.sha256(raw).hexdigest().upper())

    def test_malformed_protocol_and_contradictory_claims_rejected(self):
        base = fixture([row()])
        mutations = [base[:-1], base+'\n', base+'garbage\n', base.replace(' atomic=0', ' atomic=1'),
            base.replace('complete=1', 'complete=0', 1), base.replace('released=0', 'released=1', 1),
            base.replace('owned_exactly=0', 'owned_exactly=1', 1), base.replace('expected_pid=42', 'expected_pid=042'),
            base.replace('expected_pid=42', 'expected_pid=4294967296'),
            base.replace('started_ms=100', 'started_ms=18446744073709551616'),
            base.replace('finished_ms=101', 'finished_ms=99'),
            base.replace('retained=1', 'retained=65'), base.replace('matched=1', 'matched=0', 1),
            base.replace('TABLE index=1', 'TABLE index=0'), base.replace('ENDPOINT index=1', 'ENDPOINT index=0'),
            base.replace('ROW index=0', 'ROW index=1'), base.replace('table=0', 'table=4'),
            base.replace('endpoint=0', 'endpoint=4'), base.replace('owner_pid=0 reasons=6', 'owner_pid=42 reasons=6'),
            base.replace('tcp_state=11', 'tcp_state=2'), base.replace('reasons=6', 'reasons=0'),
            base.replace('exact=1', 'exact=0'), base.replace('scanned=1', 'scanned=0'),
            base.replace('attempted=1', 'attempted=0', 1), base.replace('calls=2', 'calls=6', 1),
            base.replace('7F000001', '7f000001'), base.replace('7F000001', 'GG000001'),
            base.replace('source_authenticity=0', 'source_authenticity=1'),
            base.replace('local_port=7898', 'local_port=7898 extra=1'),
            base.replace('local_port=7898', 'local_port=+7898'),
            base.replace('local_port=7898', 'local_port=-1'),
            base.replace('\n', '\r\n', 1), base.replace('TABLE', '\tTABLE', 1), base.replace('ROW', 'RÖW')]
        for changed in mutations:
            with self.subTest(text=changed[:200]), self.assertRaises(ValueError):
                reader.parse(changed)

    def test_reordered_rows_and_nonrelevant_addresses_rejected(self):
        text = fixture([row(1, 3), row()])
        with self.assertRaises(ValueError): reader.parse(text)
        with self.assertRaises(ValueError): reader.parse(fixture([row()]).replace('7F000001', '7F000002', 1))

    def test_input_bound_and_types(self):
        for value in (None, 0, b'', b'\x80', b'a'*32769):
            with self.subTest(value=type(value)), self.assertRaises(ValueError): reader.parse(value)


if __name__ == '__main__':
    unittest.main()

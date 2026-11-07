"""Offline checks for the recorded VM boundary and byte-preserving transport.

The native 24-flow/WFP/Job proof is checked separately by review_a706.py.
These checks derive consistency from raw records and transferred file bytes.
"""
import argparse
from datetime import datetime
import hashlib
import json
from pathlib import Path

V1 = 'DF7B76DFD55D53598532ADC213D1762BC9CBE0184D118AA999B51E2A217F2DE6'
V2 = '506859FC5A50CD7E00B76A0A2332B7AFB8C47159C2F92BA03C6E8DDE08F4E63B'
OWNER = '0ac39749ce694079b7418b498ff8f12c'
NAMES = ('CNG-A706-Writer.exe', 'CNG-A706-Upgrade.exe', 'CNG-A706-A.exe', 'CNG-A706-B.exe', 'CNG-A706-C.exe')

def need(value, message):
    if not value:
        raise ValueError(message)

def pairs(items):
    result = {}
    for key, value in items:
        need(key not in result, 'duplicate JSON key')
        result[key] = value
    return result

def read_json(path):
    return json.loads(path.read_text(encoding='utf-8-sig'), object_pairs_hook=pairs)

def sha(path):
    need(path.is_file() and path.stat().st_size <= 16 * 1024 * 1024, 'file missing/too large: ' + path.name)
    return hashlib.sha256(path.read_bytes()).hexdigest().upper()

def stamp(value):
    result = datetime.fromisoformat(value.replace('Z', '+00:00'))
    need(result.tzinfo is not None and result.utcoffset().total_seconds() == 0, 'UTC required')
    return result

def indexed(rows, expected):
    need(isinstance(rows, list) and len(rows) == len(expected), 'PE inventory length')
    names = [row['Name'] for row in rows]
    need(len(set(names)) == len(names) and set(names) == set(expected), 'PE inventory names')
    return {row['Name']: row for row in rows}

def review(capture):
    pre = read_json(capture / 'host-preflight.json')
    post = read_json(capture / 'host-runtime.json')
    guest = read_json(capture / 'guest-runtime.json')
    created = read_json(capture / 'a706-vm-created.json')
    booted = read_json(capture / 'a706-boot-complete.json')
    hygiene = read_json(capture / 'a706-setup-clean.json')
    need(created['Schema'] == 'CNG_A706_VM_CREATED_V1' and created['Nonce'] == OWNER and created['Name'] == 'CNG-A706-Identity-0ac39749' and created['NICs'] == 0, 'created VM scope')
    need(booted['Schema'] == 'CNG_A706_BOOT_COMPLETE_V1' and booted['Nonce'] == OWNER and booted['State'] == 'Off' and booted['NICs'] == 0, 'booted VM scope')
    need(created['Id'] == booted['Id'] == hygiene['Id'] == pre['VM'] == post['VM'], 'VM ID not bound to creation/boot/hygiene')
    need(created['State'] == 'Off' and created['MemoryStartup'] == 1879048192 and created['ProtectedUnchanged'] is True and booted['ProtectedUnchanged'] is True, 'created memory/protected boundary')
    need(created['Disk'] == r'D:\Hyper-V\CNG-A706-Identity-20261107-0ac39749ce694079b7418b498ff8f12c\Guest\Guest.vhdx', 'created disk ownership')
    need(hygiene['Schema'] == 'CNG_A706_SETUP_CLEAN_V1' and hygiene['Nonce'] == OWNER and hygiene['Hygiene']['UnattendedCredentialRemoved'] is True and hygiene['Hygiene']['AutoLogonDisabled'] is True, 'unattended credential cleanup')
    need(pre['VM'] == post['VM'] and pre['VM'], 'VM ID changed')
    need(pre['State'] == post['State'] == 'Off', 'VM before/after state')
    need(type(pre['VMNICs']) is int and type(post['VMNICs']) is int and pre['VMNICs'] == post['VMNICs'] == 0, 'VM NIC boundary')
    need(pre['RequiredKiB'] == 3407872 and pre['FreeKiB'] >= pre['RequiredKiB'], 'memory gate')
    need(post['Failure'] is None and post['ShutdownFailure'] is None, 'host action failed')
    need(stamp(pre['UTC']) <= stamp(post['UTC']), 'host timing order')
    need(pre['Protected'] == post['Protected'] and isinstance(pre['Protected'], list) and pre['Protected'], 'protected VM drift')
    need(pre['Switches'] == post['Switches'] and isinstance(pre['Switches'], list) and pre['Switches'], 'switch inventory drift')
    need(guest['Nonce'] == post['Nonce'] and len(guest['Nonce']) == 32 and all(x in '0123456789abcdef' for x in guest['Nonce']), 'capture nonce')
    need(guest['Directory'] == 'C:\\CNG-A706\\' + guest['Nonce'], 'guest output directory')
    need(post['WriterSHA256'] == V1, 'host writer source pin')
    need(type(guest['WriterPID']) is int and guest['WriterPID'] > 0, 'writer PID')
    need(guest['TimedOut'] is False and guest['Failure'] is None and guest['ExitCode'] == 0, 'guest process failure')
    for scope in (guest['Before'], guest['After']):
        need(scope['Hostname'] == 'CNG-A706-LAB' and scope['Build'] == '26300' and scope['OwnerNonce'] == OWNER, 'guest identity')
        need(scope['HostVMName'] == 'CNG-A706-Identity-0ac39749' and scope['Manufacturer'] == 'Microsoft Corporation' and scope['Model'] == 'Virtual Machine', 'guest VM owner')
        need(scope['Admin'] is True and scope['BFE'] == 'Running', 'guest privilege/BFE')
        for field in ('PhysicalNICs', 'NonLoopbackAddresses', 'DefaultRoutes'):
            need(type(scope[field]) is int and scope[field] == 0, 'guest network boundary ' + field)
    need({k: v for k, v in guest['Before'].items() if k != 'UTC'} == {k: v for k, v in guest['After'].items() if k != 'UTC'}, 'guest scope changed')
    need(stamp(guest['Before']['UTC']) <= stamp(guest['StartedUTC']) <= stamp(guest['After']['UTC']) <= stamp(guest['FinishedUTC']), 'guest timing order')
    need(stamp(pre['UTC']) <= stamp(guest['StartedUTC']) <= stamp(guest['FinishedUTC']) <= stamp(post['UTC']), 'host/guest execution envelope')
    copies, final = indexed(guest['Copies'], NAMES), indexed(guest['FinalCopies'], NAMES)
    for name in NAMES:
        before = V2 if name == 'CNG-A706-Upgrade.exe' else V1
        after = V2 if name in ('CNG-A706-Upgrade.exe', 'CNG-A706-A.exe') else V1
        need(copies[name]['SHA256'] == before and final[name]['SHA256'] == after, 'PE transition ' + name)
        need(final[name]['SHA256'] == sha(capture / name) and final[name]['Bytes'] == (capture / name).stat().st_size, 'final PE transfer ' + name)
    for field, name in (('Stdout', 'a706-native.stdout.txt'), ('Stderr', 'a706-native.stderr.txt'), ('Absence', 'a706-absence.txt'), ('ChildReceipts', 'a706-child-receipts.zip')):
        metadata = guest[field]
        need(metadata['Name'] == name and metadata['Bytes'] == (capture / name).stat().st_size and metadata['SHA256'] == sha(capture / name), 'raw transfer ' + field)
    need((capture / 'a706-native.stderr.txt').read_bytes() == b'', 'native stderr')
    starts = [line for line in (capture / 'a706-native.stdout.txt').read_text(encoding='ascii').splitlines() if line.startswith('A706 START ')]
    need(len(starts) == 1, 'native START cardinality')
    fields = pairs(item.split('=', 1) for item in starts[0].split()[2:])
    need(fields['nonce'] == guest['Nonce'] and int(fields['writer_pid']) == guest['WriterPID'], 'native writer PID/nonce not bound to transport')
    need(guest['ChildCount'] == 29 and guest['CaseCount'] == 24 and guest['BranchCount'] == 5, 'raw receipt counts')
    collection = guest['Collection']
    need(type(collection['Original']) is int and collection['Original'] in (0, 1), 'collection original type')
    need(collection['Prepared'] == 1 and collection['Restored'] == collection['Original'], 'collection not restored')
    absence = guest['AbsenceResult']
    need(type(absence['Pid']) is int and absence['Pid'] > 0 and absence['ExitCode'] == 0 and absence['EmptyStderr'] is True, 'independent absence process')
    need(absence['CollectionOriginal'] == collection['Original'] and absence['CollectionPrepared'] == 1 and absence['CollectionRestored'] == collection['Original'], 'independent collection metadata')
    expected = 'A706 ABSENT stage=failure_recheck sublayer=1 filters=2 session=1\nA706 COLLECTION recheck=' + str(collection['Original'])
    actual = (capture / 'a706-absence.txt').read_text(encoding='ascii').rstrip().replace('\r', '')
    need(actual == expected and absence['Matches'] is True and absence['IndependentCollectionMatches'] is True, 'independent raw absence/collection')
    return {'schema': 'CNG_A706_OUTER_REPLAY_V1', 'verified': True, 'nonce': guest['Nonce'], 'vm_id': pre['VM'],
            'memory_gate_verified': True, 'guest_and_vm_nics_zero_recorded': True, 'old_vm_and_switch_records_equal': True,
            'five_final_pe_transfers_verified': True, 'collection_original': collection['Original'], 'collection_restore_and_independent_readback_verified': True,
            'independent_absence_process_pid': absence['Pid'], 'source_of_historical_boundary': 'recorded host and guest snapshots; not a live host query',
            'native_wfp_flow_replay_required_separately': True}

if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--capture', required=True, type=Path)
    args = parser.parse_args()
    print(json.dumps(review(args.capture), indent=2, sort_keys=True))

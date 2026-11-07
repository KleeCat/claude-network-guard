"""Bind the independent A7-04 replay to its isolated VM and transferred streams."""

from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import struct
import sys
from zipfile import ZipFile


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def read(path):
    return json.loads(path.read_text(encoding='utf-8-sig'))


def sha256(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest().upper()


def utc(value):
    return datetime.fromisoformat(value.replace('Z', '+00:00'))


def filetime(value):
    return datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=value // 10)


control, evidence, replay_path = (Path(arg) for arg in sys.argv[1:4])
runtime = read(control / 'runtime' / 'runtime-review.json')
creation = read(control / 'guest-vm-created.json')
boot = read(control / 'guest-boot-ready.json')
guest = read(evidence / 'guest-runtime.json')
pre = read(evidence / 'host-preflight.json')
host = read(evidence / 'host-runtime.json')
replay = read(replay_path)
nonce = runtime['Nonce']
writer = runtime['WriterSHA256']
require(nonce == guest['Nonce'] == host['Nonce'], 'run nonce')
require(creation['Id'] == boot['Id'] == pre['VM'] == host['VM'], 'guest VM identity')
require(creation['Name'] == 'CNG-A704-IPC', 'guest name')
require(creation['NICs'] == boot['HostNICs'] == pre['HostNICs'] == host['HostNICs'] == 0, 'Hyper-V NIC count')
require(creation['State'] == pre['State'] == host['State'] == 'Off', 'Hyper-V Off readback')
require(pre['FreeKiB'] >= pre['RequiredKiB'], 'host memory reserve')
require(host['Failure'] is None and host['ShutdownFailure'] is None, 'host/guest launcher failure')
require(guest['Failure'] is None and guest['TimedOut'] is False and guest['ExitCode'] == 0 and guest['WriterPID'] > 0, 'native writer exit')
require(host['WriterSHA256'] == writer and guest['Directory'] == 'C:\\CNG-A704-Lab\\' + nonce, 'writer/hash/lab directory')
require({c['Name'] for c in guest['Copies']} == {f'CNG-A704-{role}.exe' for role in ('Writer','Target','Cowork','Code','NonTarget')}, 'fixture role filenames')
require(len(guest['Copies']) == 5 and all(c['SHA256'] == writer and c['Bytes'] == runtime['WriterBytes'] for c in guest['Copies']), 'fixture PE equality')
require(boot['Guest']['Hostname'] == 'CNG-A704-IPC' and boot['Guest']['NICs'] == 0, 'guest boot proof')
for scope in (guest['Before'], guest['After']):
    require(scope['Hostname'] == 'CNG-A704-IPC' and scope['Build'] == '26300' and scope['BFE'] == 'Running' and scope['Admin'] is True, 'guest runtime identity')
    require(scope['PhysicalNICs'] == scope['NonLoopbackAddresses'] == scope['DefaultRoutes'] == 0, 'guest network isolation')
for key, name in (('Stdout','a704-native.stdout.txt'),('Stderr','a704-native.stderr.txt'),
                  ('Absence','a704-absence.txt'),('ChildReceipts','a704-child-receipts.zip')):
    expected = guest[key]
    path = evidence / name
    require(expected['Name'] == name and expected['SHA256'] == sha256(path) and expected['Bytes'] == path.stat().st_size, f'{key} transfer')
require(guest['Stdout']['Bytes'] > 0 and guest['Stderr']['Bytes'] == 0, 'streams non-empty stdout/empty stderr')
require(guest['AbsenceResult'] == {'ExitCode': 0, 'Matches': True, 'EmptyStderr': True}, 'fresh process WFP absence')
require((evidence / 'a704-absence.txt').read_text(encoding='ascii') == 'A704 ABSENT stage=failure_recheck sublayer=1 filters=18\n', 'fresh process WFP absence stream')
require(utc(pre['UTC']) <= utc(guest['Before']['UTC']) <= utc(guest['StartedUTC']) <= utc(guest['After']['UTC']) <= utc(guest['FinishedUTC']) <= utc(host['UTC']), 'host/guest chronology')
require(replay['schema'] == 'A704_INDEPENDENT_REPLAY_V1' and replay['verified'] is True and replay['nonce'] == nonce and replay['production_authorized'] is False, 'independent replay schema and verdict')
require(replay['stdout_sha256'] == guest['Stdout']['SHA256'] and replay['stderr_sha256'] == guest['Stderr']['SHA256'], 'bind replay to raw streams')
tcp, pipes = replay['tcp'], replay['named_pipe']
with ZipFile(evidence / 'a704-child-receipts.zip') as archive:
    require(len(tcp) == 96 and len(pipes) == 16 and guest['ChildCount'] == 112, 'TCP and pipe row counts')
    require(len(archive.infolist()) == 112 and set(archive.namelist()) == {f'case-{i}.bin' for i in range(112)}, 'child receipt archive entries')
    for item in tcp + pipes:
        name = f"case-{item['case']}.bin"
        require(archive.getinfo(name).file_size == 40, f'{name}: fixed length')
        case, pid, result, error, local, remote, start, end = struct.unpack('<IIIIHH4xQQ', archive.read(name))
        require((case, pid, result, error, local, remote) == (item['case'], item['pid'], item['exit'], item['native_error'], item.get('local', 0), item.get('remote', 0)), f'{name}: identity, outcome and ports')
        require(utc(guest['StartedUTC']) <= filetime(start) <= filetime(end) <= utc(guest['FinishedUTC']), f'{name}: inside guest launcher time')
        if 'lane' in item:
            require(item['start'] <= start <= end <= item['end'], f'{name}: inside writer time')
        else:
            require(item['start'] == start and item['end'] == end, f'{name}: pipe time')
print(json.dumps({
    'Schema': 'CNG_A704_OUTER_REPLAY_V1', 'VM': host['VM'], 'Nonce': nonce,
    'WindowsBuild': f"{guest['Before']['Build']}.{guest['Before']['UBR']}",
    'WriterPID': guest['WriterPID'], 'WriterSHA256': writer,
    'StdoutSHA256': guest['Stdout']['SHA256'], 'StderrSHA256': guest['Stderr']['SHA256'],
    'FreshAbsenceSHA256': guest['Absence']['SHA256'], 'ChildArchiveSHA256': guest['ChildReceipts']['SHA256'],
    'ChildReceiptsVerified': guest['ChildCount'],
    'ReplaySHA256': sha256(replay_path), 'HostNICs': host['HostNICs'],
    'GuestNICsBeforeAfter': [guest[phase]['PhysicalNICs'] for phase in ('Before','After')],
    'NonLoopbackAddressesBeforeAfter': [guest[phase]['NonLoopbackAddresses'] for phase in ('Before','After')],
    'DefaultRoutesBeforeAfter': [guest[phase]['DefaultRoutes'] for phase in ('Before','After')],
    'NativeStartedUTC': guest['StartedUTC'], 'NativeFinishedUTC': guest['FinishedUTC'],
    'GuestOffAfter': host['State'] == 'Off', 'ScopeAndTransfersVerified': True,
}, indent=2))

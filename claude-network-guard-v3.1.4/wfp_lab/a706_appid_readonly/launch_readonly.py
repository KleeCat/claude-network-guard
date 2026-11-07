"""Outer evidence controller; never requests elevation or writes network state."""
import hashlib
import json
from pathlib import Path
import subprocess
import uuid
from datetime import datetime, timezone
import shutil

STAGE = Path(__file__).resolve().parent

def now():
    return datetime.now(timezone.utc).isoformat()

def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def write(path, value):
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + '\n')

def command_json(arguments):
    return json.loads(subprocess.check_output(arguments, timeout=20))

def host_snapshot(package):
    process = subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
                              '-File', package['package_windows'] + '\\Outer-Host-Snapshot.ps1'],
                             capture_output=True, timeout=35)
    if process.returncode or process.stderr:
        raise RuntimeError('WINDOWS_SNAPSHOT_FAILED:' + process.stderr.decode('gb18030', errors='replace'))
    return {'schema': 'CNG_A706_HOST_NETWORK_V1', 'utc': now(),
            'windows': json.loads(process.stdout),
            'wsl': {'addresses': command_json(['ip', '-j', 'address']),
                    'routes4': command_json(['ip', '-4', '-j', 'route', 'show', 'table', 'all']),
                    'routes6': command_json(['ip', '-6', '-j', 'route', 'show', 'table', 'all']),
                    'rules4': command_json(['ip', '-4', '-j', 'rule']),
                    'rules6': command_json(['ip', '-6', '-j', 'rule']),
                    'hosts_sha256': digest('/etc/hosts'), 'resolv_sha256': digest('/etc/resolv.conf')}}

def main():
    package = json.loads((STAGE / 'execution-package.json').read_text())
    for name, sha in package['source_sha256'].items():
        if digest(Path(package['package_wsl']) / name) != sha or digest(STAGE / name) != sha:
            raise RuntimeError('SOURCE_PIN_CHANGED:' + name)
    nonce = uuid.uuid4().hex
    out = STAGE / ('run-' + nonce)
    out.mkdir()
    root = Path('/mnt/c/CDKTemp/CNG-A706-ReadOnly-' + nonce)
    write(out / 'execution-package.json', package)
    write(out / 'outer-host-before.json', host_snapshot(package))
    arguments = ['powershell.exe', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File',
                 package['package_windows'] + '\\Run-ReadOnlyAppId.ps1', '-Nonce', nonce,
                 '-ExpectedProbeSourceSha256', package['source_sha256']['IdentityProbe.cs'],
                 '-ExpectedSupervisorSourceSha256', package['source_sha256']['JobSupervisor.cs'],
                 '-ExpectedRunnerSha256', package['source_sha256']['Run-ReadOnlyAppId.ps1']]
    started = now()
    try:
        process = subprocess.run(arguments, capture_output=True, timeout=90)
        (out / 'runner.stdout.txt').write_bytes(process.stdout)
        (out / 'runner.stderr.txt').write_bytes(process.stderr)
        write(out / 'outer-execution.json', {'nonce': nonce, 'started_utc': started, 'finished_utc': now(),
                                           'arguments': arguments, 'returncode': process.returncode,
                                           'windows_root': str(root).replace('/mnt/c/', 'C:/').replace('/', '\\')})
    finally:
        write(out / 'outer-host-after.json', host_snapshot(package))
        if root.exists():
            shutil.copytree(root, out / 'evidence')
    before = json.loads((out / 'outer-host-before.json').read_text())
    after = json.loads((out / 'outer-host-after.json').read_text())
    comparison = {'windows_equal': before['windows'] == after['windows'], 'wsl_equal': before['wsl'] == after['wsl'],
                  'source_pins_equal': all(digest(Path(package['package_wsl']) / n) == h and digest(STAGE / n) == h
                                           for n, h in package['source_sha256'].items()),
                  'runtime_absent': not (root / 'runtime').exists()}
    write(out / 'outer-host-comparison.json', comparison)
    print(json.dumps({'out': str(out), 'returncode': process.returncode, 'comparison': comparison,
                      'stdout': process.stdout.decode('utf8', errors='replace'),
                      'stderr': process.stderr.decode('gb18030', errors='replace')}, indent=2))
    if process.returncode or process.stderr or not all(comparison.values()):
        raise SystemExit(1)

if __name__ == '__main__':
    main()

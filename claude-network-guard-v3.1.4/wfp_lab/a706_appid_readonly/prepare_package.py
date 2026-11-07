import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import uuid

STAGE = Path(__file__).resolve().parent
NAMES = ('IdentityProbe.cs', 'JobSupervisor.cs', 'Run-ReadOnlyAppId.ps1', 'Preflight-CompileOnly.ps1', 'Outer-Host-Snapshot.ps1')

def windows(path):
    return str(path).replace('/mnt/c/', 'C:/').replace('/', '\\')

def main():
    package = Path('/mnt/c/CDKTemp/CNG-A706-ReadOnly-Sources-20261107-' + uuid.uuid4().hex)
    package.mkdir()
    for name in NAMES:
        shutil.copy2(STAGE / name, package / name)
    meta = {'package_wsl': str(package), 'package_windows': windows(package),
            'source_sha256': {n: hashlib.sha256((package / n).read_bytes()).hexdigest() for n in NAMES}}
    (STAGE / 'execution-package.json').write_text(json.dumps(meta, indent=2) + '\n')
    compile_root = 'C:\\CDKTemp\\CNG-A706-CompileOnly-' + uuid.uuid4().hex
    result = subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
                             '-File', windows(package / 'Preflight-CompileOnly.ps1'), '-CompileRoot', compile_root],
                            capture_output=True, timeout=45)
    attempt = STAGE / ('compile-attempt-' + uuid.uuid4().hex)
    attempt.mkdir()
    (attempt / 'package.json').write_text(json.dumps(meta, indent=2) + '\n')
    (attempt / 'stdout.txt').write_bytes(result.stdout)
    (attempt / 'stderr.txt').write_bytes(result.stderr)
    (attempt / 'status.json').write_text(json.dumps({'returncode': result.returncode, 'compile_root': compile_root}) + '\n')
    (STAGE / 'compile-only.stdout.txt').write_bytes(result.stdout)
    (STAGE / 'compile-only.stderr.txt').write_bytes(result.stderr)
    print(json.dumps({'attempt': str(attempt), 'returncode': result.returncode,
                      'stdout': result.stdout.decode('utf8', errors='replace'),
                      'stderr': result.stderr.decode('gb18030', errors='replace'), 'pins': meta['source_sha256']}, indent=2))
    raise SystemExit(result.returncode)

if __name__ == '__main__':
    main()

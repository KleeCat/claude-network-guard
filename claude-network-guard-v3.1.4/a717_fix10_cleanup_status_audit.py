"""Pin both sources; outside lifecycle only the version and exception include change.

A static scope gate cannot prove runtime cleanup or authorize WFP execution.
"""
from __future__ import annotations
import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BASE = ROOT / 'wfp_lab' / 'CNG-WfpLab-FIX9-ScopedJobTree-NotRun.cpp'
CANDIDATE = ROOT / 'wfp_lab' / 'CNG-WfpLab-FIX10-ExplicitCleanupStatus-NotRun.cpp'
FIX9_SHA256 = 'E7F86FDDE7438BBC41D7CCC785F9EBEBF8990F43B4EB4C49B0999DBB534EC973'
FIX10_SHA256 = '72A6B50AE64436B47BF6273C4F584F0D5820EC7B7637F5F6D5B33B8FC506CBDC'
START = 'struct ProbeResult {'
END = '\nvoid PrintProbeOutput('


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest().upper()


def sections(text: str) -> tuple[str, str, str]:
    if text.count(START) != 1 or text.count(END) != 1:
        raise ValueError('A717_LIFECYCLE_BOUNDARY_NOT_UNIQUE')
    i, j = text.index(START), text.index(END)
    if j <= i or j - i > 24000:
        raise ValueError('A717_LIFECYCLE_SECTION_INVALID')
    return text[:i], text[i:j], text[j:]


def verify_scope(base: str, candidate: str) -> int:
    normalized = base.replace('FIX9', 'FIX10').replace(
        '#include <iostream>', '#include <exception>\n#include <iostream>', 1)
    old_prefix, _, old_suffix = sections(normalized)
    new_prefix, lifecycle, new_suffix = sections(candidate)
    if (old_prefix, old_suffix) != (new_prefix, new_suffix):
        raise ValueError('A717_NON_LIFECYCLE_CODE_CHANGED')
    for forbidden in ('Fwpm', 'FWPM_', 'FWP_ACTION_', 'WinHttp', 'ShellExecute',
                      'TerminateJobObject', 'CREATE_BREAKAWAY_FROM_JOB'):
        if forbidden in lifecycle:
            raise ValueError('A717_LIFECYCLE_SCOPE_EXPANDED_' + forbidden)
    return len(lifecycle)


def audit(base: bytes, candidate: bytes) -> int:
    if digest(base) != FIX9_SHA256:
        raise ValueError('A717_FIX9_PIN_CHANGED')
    if digest(candidate) != FIX10_SHA256:
        raise ValueError('A717_FIX10_PIN_CHANGED')
    return verify_scope(base.decode('utf-8'), candidate.decode('utf-8'))


def main() -> None:
    size = audit(BASE.read_bytes(), CANDIDATE.read_bytes())
    print('A717_FIX9_UNCHANGED_SHA256=' + FIX9_SHA256)
    print('A717_FIX10_NOT_RUN_SHA256=' + FIX10_SHA256)
    print('A717_REVIEWED_LIFECYCLE_SECTION_CHARACTERS=' + str(size))
    print('A717_WFP_IDENTITY_AND_LAB_GATE_BYTES_UNCHANGED_EXCEPT_VERSION_LABEL')
    print('A717_FULL_FIX10_PROGRAM_COMPILE_ONLY_NO_EXECUTION')
    print('A717_PRODUCTION_AUTHORIZED=False')


if __name__ == '__main__':
    main()

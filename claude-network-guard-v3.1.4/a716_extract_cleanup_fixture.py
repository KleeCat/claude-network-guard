"""Compare two pinned lifecycle helpers in one independently pinned Win32 fixture.

Only the fixed FIX9/FIX10 sources are accepted. Four source slices are copied
verbatim; the original eight-second deadline is not shortened. Test wrappers
observe real API calls and restrict faults/rescue to the fixture's own handles.
No complete WFP program is emitted or executed by this generator.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent
SOURCES = {
    'fix9': (ROOT / 'wfp_lab' / 'CNG-WfpLab-FIX9-ScopedJobTree-NotRun.cpp',
             'E7F86FDDE7438BBC41D7CCC785F9EBEBF8990F43B4EB4C49B0999DBB534EC973'),
    'fix10': (ROOT / 'wfp_lab' / 'CNG-WfpLab-FIX10-ExplicitCleanupStatus-NotRun.cpp',
              '72A6B50AE64436B47BF6273C4F584F0D5820EC7B7637F5F6D5B33B8FC506CBDC'),
}
FIXTURE = ROOT / 'a716_cleanup_failure_windows_fixture.cpp'
FIXTURE_SHA256 = '86D525D282B9931F3B55DCF039C89326E44A3CE54F5181E5E6F8217CB2FBE385'
MARKER = '// A716_INSERT_EXACT_HELPERS'
SECTIONS = (
    ('constexpr DWORD kProbeTimeoutMs =', '\nconstexpr ULONGLONG kMaxActiveMs'),
    ('std::string WfpError(const char*', '\nstruct Session {'),
    ('struct ScopedHandle {', '\nstruct ScopedCrypto {'),
    ('struct ProbeResult {', '\nvoid PrintProbeOutput('),
)
WRAPPED_APIS = ('CreateJobObjectW', 'SetInformationJobObject', 'CreateProcessW',
                'AssignProcessToJobObject', 'ResumeThread', 'CloseHandle', 'TerminateProcess')
FORBIDDEN = (
    'Fwpm', 'FWPM_', 'FWP_ACTION_', 'FWP_CONDITION_', 'fwpmu.h', 'Fwpuclnt',
    'WinHttp', 'WinInet', 'winsock', 'WSAStartup', 'RegSetValue', 'ShellExecute',
    'LoadLibrary', 'GetProcAddress', 'CreateRemoteThread', 'system(', 'taskkill',
    'CREATE_BREAKAWAY_FROM_JOB', 'JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK',
    'TerminateJobObject', 'LabExePath(', 'RequirePinnedProbeHash(',
    'ApplyTemporaryFilters(', 'VerifyLabOnlyPreconditions(',
)


def sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest().upper()


def extract_sections(text: str) -> tuple[str, ...]:
    parts = []
    for start, end in SECTIONS:
        if text.count(start) != 1 or text.count(end) != 1:
            raise ValueError('A716_AMBIGUOUS_EXTRACTION_BOUNDARY')
        i, j = text.index(start), text.index(end)
        if j <= i or j - i > 24000:
            raise ValueError('A716_INVALID_EXTRACTION_SPAN')
        parts.append(text[i:j])
    return tuple(parts)


def generate(variant: str, source: bytes, fixture: bytes) -> str:
    if variant not in SOURCES:
        raise ValueError('A716_ONLY_PINNED_FIX9_OR_FIX10_ALLOWED')
    if sha256(source) != SOURCES[variant][1]:
        raise ValueError('A716_' + variant.upper() + '_SOURCE_HASH_MISMATCH')
    if sha256(fixture) != FIXTURE_SHA256:
        raise ValueError('A716_REVIEWED_FIXTURE_HASH_MISMATCH')
    template = fixture.decode('utf-8')
    if template.count(MARKER) != 1:
        raise ValueError('A716_INSERTION_MARKER_NOT_UNIQUE')
    helpers = '\n\n'.join(extract_sections(source.decode('utf-8')))
    result = ('constexpr bool kExpectCleanupFix = ' +
              ('true' if variant == 'fix10' else 'false') + ';\n' +
              template.replace(MARKER, helpers))
    for symbol in FORBIDDEN:
        if symbol in result:
            raise ValueError('A716_FORBIDDEN_API_OR_SCOPE_' + symbol)
    if result.count('CreateProcessW(') != 3:
        raise ValueError('A716_UNEXPECTED_PROCESS_LAUNCH_SITE')
    # Both reviewed duplications are PROCESS handles: observation and reduced
    # access for a real TerminateProcess denial. Never retain a duplicate Job.
    if result.count('DuplicateHandle(') != 2:
        raise ValueError('A716_UNREVIEWED_HANDLE_DUPLICATION')
    begin = result.index(helpers)
    end = begin + len(helpers)
    for name in WRAPPED_APIS:
        define, undef = '#define ' + name + ' ', '#undef ' + name + '\n'
        if (result.count(define) != 1 or result.count(undef) != 1 or
                result.index(define) >= begin or result.index(undef) < end):
            raise ValueError('A716_WRAPPER_FENCE_INVALID_' + name)
    return result


def main() -> None:
    if len(sys.argv) != 3 or sys.argv[1] not in SOURCES:
        raise SystemExit('Usage: python -B a716_extract_cleanup_fixture.py fix9|fix10 FRESH_OUTPUT_CPP')
    variant = sys.argv[1]
    output = Path(sys.argv[2])
    if output.suffix.lower() != '.cpp' or output.is_symlink():
        raise SystemExit('A716_FRESH_CPP_OUTPUT_REQUIRED')
    source, pin = SOURCES[variant]
    rendered = generate(variant, source.read_bytes(), FIXTURE.read_bytes())
    # Exclusive creation refuses overwrite and handles a symlink race safely.
    with output.open('x', encoding='utf-8', newline='\n') as stream:
        stream.write(rendered)
    print('A716_HELPER_VARIANT=' + variant.upper())
    print('A716_PINNED_SOURCE_SHA256=' + pin)
    print('A716_REVIEWED_FIXTURE_SHA256=' + FIXTURE_SHA256)
    print('A716_GENERATED_SHA256=' + sha256(rendered.encode('utf-8')))
    print('A716_EXACT_HELPERS_ORIGINAL_8000MS_DEADLINE_ONLY')
    print('A716_NO_FULL_WFP_PROGRAM_OR_NETWORK_APIS')
    print('A716_PRODUCTION_AUTHORIZED=False')


if __name__ == '__main__':
    main()

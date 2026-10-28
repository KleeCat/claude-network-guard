"""Offline provenance tests; never count these as Windows runtime tests."""
import contextlib
import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import a715_extract_fix9_windows_fixture as a715
import a716_cleanup_failure_fixture as a716


class CleanupInjectionProof(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = a715.SOURCE.read_bytes()
        cls.fixture = a715.FIXTURE.read_bytes()
        cls.base = a715.generate(cls.source, cls.fixture)
        cls.result = a716.generate(cls.source, cls.fixture)

    def test_a715_provenance_preserved(self):
        self.assertEqual(a715.sha256(self.base.encode('utf-8')), a716.BASE_GENERATED_SHA256)
        self.assertEqual(a715.sha256(self.source), a715.SOURCE_SHA256)
        self.assertEqual(a715.sha256(self.fixture), a715.FIXTURE_SHA256)

    def test_all_four_source_helper_slices_exact_and_unique(self):
        for chunk in a715.extract_sections(self.source.decode('utf-8')):
            self.assertEqual(self.result.count(chunk), 1)

    def test_only_seven_test_shims_and_no_executable_writer(self):
        for name in ('CreateJobObjectW', 'SetInformationJobObject', 'CreateProcessW',
                     'AssignProcessToJobObject', 'ResumeThread', 'CloseHandle',
                     'TerminateProcess'):
            self.assertEqual(self.result.count('#define ' + name + ' fixture::'), 1)
            self.assertEqual(self.result.count('#undef ' + name), 1)
        for token in a715.FORBIDDEN + ('ApplyTemporaryFilters(', 'VerifyLabOnlyPreconditions('):
            self.assertNotIn(token, self.result)

    def test_original_eight_second_deadline_still_present(self):
        self.assertIn('constexpr DWORD kProbeTimeoutMs = 8000;', self.result)

    def test_generated_name_guard_matches_existing_a716_workflow_executable(self):
        workflow = (a716.ROOT.parent / '.github' / 'workflows' /
                    'cng-v314-a716-cleanup-failure-fixture.yml').read_text(encoding='utf-8')
        self.assertIn('/Fe"%RUNNER_TEMP%\\CNG-A716-fixture.exe"', workflow)
        self.assertIn("Join-Path $env:RUNNER_TEMP 'CNG-A716-fixture.exe'", workflow)
        expected = ('    Require(OwnExe().find(L"CNG-A716-") != std::wstring::npos, '
                    '"UNIQUE_FIXTURE_NAME_REQUIRED");\n')
        self.assertEqual(self.result.count(expected), 1)
        self.assertIn('OwnExe().find(L"CNG-A715-")', self.base)
        self.assertNotIn('OwnExe().find(L"CNG-A715-")', self.result)

    def test_job_close_failure_is_injected_before_real_close(self):
        start = self.result.index('BOOL WINAPI HookClose(')
        end = self.result.index('} // namespace fixture', start)
        fragment = self.result[start:end]
        self.assertLess(fragment.index('return FALSE; // Inject failure'),
                        fragment.index('const BOOL ok = ::CloseHandle(handle);'))
        self.assertIn('++active->closeJobInjected;', fragment)

    def test_direct_termination_failure_is_limited_to_own_child(self):
        frag = self.result[self.result.index('BOOL WINAPI HookTerminate('):
                           self.result.index('BOOL WINAPI HookClose(')]
        self.assertIn('GetProcessId(process) == active->childPid', frag)
        self.assertIn('WaitForSingleObject(active->child, 0) == WAIT_TIMEOUT', frag)
        self.assertIn('return ::TerminateProcess(process, code);', frag)

    def test_negative_success_and_exception_both_require_live_descendant(self):
        self.assertIn('A716_EXPECTED_NEGATIVE_SUCCESS_RETURN_JOB_CLOSE_FAILED_DESCENDANT_SURVIVED', self.result)
        self.assertIn('A716_EXPECTED_NEGATIVE_ERROR_PATH_JOB_CLOSE_FAILED_DESCENDANT_SURVIVED', self.result)
        self.assertIn('WaitForSingleObject(state.descendant, 0) == WAIT_TIMEOUT', self.result)
        self.assertIn('state.unrelatedOutsideJob', self.result)

    def test_no_emergency_recovery_before_assertions(self):
        case = self.result[self.result.index('void A716CloseJobFailure('):
                           self.result.index('void A716TerminationFailure(')]
        self.assertLess(case.index('A716_EXPECTED_LIVE_JOB_DESCENDANT_NOT_PRESENT'),
                        case.index('A716ReclaimExactJob(state)'))
        self.assertLess(case.index('A716_UNRELATED_CONTROL_AFFECTED_BEFORE_RECOVERY'),
                        case.index('A716ReclaimExactJob(state)'))

    def test_double_failure_requires_live_child_then_recovery(self):
        case = self.result[self.result.index('void A716TerminationFailure('):
                           self.result.index('void A716CleanupFailureCases(')]
        self.assertLess(case.index('A716_DOUBLE_FAILURE_WAS_NOT_PRESERVED'),
                        case.index('A716ReclaimExactJob(state)'))
        self.assertIn('A716_DOUBLE_FAILURE_JOB_RECOVERY_FAILED', case)

    def test_fresh_cpp_output_only(self):
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder) / 'test.cpp'
            with patch.object(sys, 'argv', ['generator', str(out)]), contextlib.redirect_stdout(io.StringIO()):
                a716.main()
            self.assertEqual(out.read_bytes(), self.result.encode('utf-8'))
            with patch.object(sys, 'argv', ['generator', str(out)]), contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(FileExistsError):
                    a716.main()

    def test_changed_source_and_template_refused(self):
        for source, template in ((self.source+b'\\nchanged', self.fixture),
                                 (self.source, self.fixture+b'\\nchanged')):
            with self.assertRaisesRegex(ValueError, 'HASH_MISMATCH'):
                a716.generate(source, template)

    def test_missing_patch_boundary_refused(self):
        with self.assertRaisesRegex(ValueError, 'UNIQUE_PATCH_BOUNDARY_MISSING'):
            a716.replace_once('hello', 'does not exist', 'new')

    def test_generation_deterministic(self):
        self.assertEqual(self.result, a716.generate(self.source, self.fixture))


if __name__ == '__main__':
    unittest.main()

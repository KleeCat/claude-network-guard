"""Source provenance, generation boundaries and safe output for A7.15.

These tests never execute Windows APIs. Real behavioral assertions live in the
13-case Windows fixture; these tests must not be counted as runtime evidence.
"""
import contextlib
import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import a715_extract_fix9_windows_fixture as a715
import a73_repository_guardrails as guard


class FixtureProvenanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = a715.SOURCE.read_bytes()
        cls.fixture = a715.FIXTURE.read_bytes()
        cls.generated = a715.generate(cls.source, cls.fixture)

    def altered_template(self, template):
        raw = template.encode('utf-8')
        with patch.object(a715, 'FIXTURE_SHA256', a715.sha256(raw)):
            return a715.generate(self.source, raw)

    def test_fix9_whole_file_matches_repository_pin(self):
        self.assertEqual(a715.sha256(self.source), guard.PINNED[guard.FIX9])
        self.assertEqual(a715.SOURCE_SHA256, guard.PINNED[guard.FIX9])

    def test_reviewed_fixture_is_independently_pinned(self):
        self.assertEqual(a715.sha256(self.fixture), a715.FIXTURE_SHA256)

    def test_extracted_sections_equal_original_bytes(self):
        source = self.source.decode('utf-8')
        chunks = a715.extract_sections(source)
        self.assertEqual(len(chunks), 4)
        for chunk, (start, end) in zip(chunks, a715.SECTIONS):
            i = source.index(start)
            j = source.index(end, i + len(start))
            self.assertEqual(chunk.encode('utf-8'), source[i:j].encode('utf-8'))
            self.assertEqual(self.generated.count(chunk), 1)

    def test_original_timeout_not_shortened_for_test(self):
        self.assertIn('constexpr DWORD kProbeTimeoutMs = 8000;', self.generated)
        self.assertEqual(self.generated.count('constexpr DWORD kProbeTimeoutMs'), 1)

    def test_generation_is_deterministic_and_does_not_change_fix9(self):
        self.assertEqual(a715.generate(self.source, self.fixture), self.generated)
        self.assertEqual(a715.SOURCE.read_bytes(), self.source)

    def test_no_full_writer_entrypoint_or_network_symbols(self):
        for forbidden in a715.FORBIDDEN + ('ApplyTemporaryFilters(', 'VerifyLabOnlyPreconditions('):
            self.assertNotIn(forbidden, self.generated)
        self.assertEqual(self.generated.count('int wmain('), 1)

    def test_api_shims_are_limited_to_exact_extracted_region(self):
        original = '\n\n'.join(a715.extract_sections(self.source.decode('utf-8')))
        i = self.generated.index(original)
        j = i + len(original)
        for name in ('CreateJobObjectW', 'SetInformationJobObject', 'CreateProcessW',
                     'AssignProcessToJobObject', 'ResumeThread', 'CloseHandle'):
            self.assertEqual(self.generated.count('#define ' + name + ' '), 1)
            self.assertEqual(self.generated.count('#undef ' + name), 1)
            self.assertLess(self.generated.index('#define ' + name + ' '), i)
            self.assertGreater(self.generated.index('#undef ' + name), j)

    def test_changed_source_is_rejected_before_extraction(self):
        with self.assertRaisesRegex(ValueError, 'SOURCE_HASH_MISMATCH'):
            a715.generate(self.source + b'\n// changed', self.fixture)

    def test_semantic_changes_allowed_by_delta_marker_checks_still_rejected(self):
        changes = (
            (b'JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;',
             b'JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK;'),
            (b'if (!AssignProcessToJobObject(', b'if (false && !AssignProcessToJobObject('),
            (b'if (handle) {', b'if (false && handle) {'),
        )
        for before, after in changes:
            with self.subTest(before=before):
                changed = self.source.replace(before, after, 1)
                self.assertNotEqual(changed, self.source)
                with self.assertRaisesRegex(ValueError, 'SOURCE_HASH_MISMATCH'):
                    a715.generate(changed, self.fixture)

    def test_changed_fixture_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'FIXTURE_HASH_MISMATCH'):
            a715.generate(self.source, self.fixture + b'\n// changed')

    def test_ambiguous_source_boundary_is_rejected(self):
        text = self.source.decode('utf-8') + '\nstruct ProbeResult {'
        with self.assertRaisesRegex(ValueError, 'AMBIGUOUS_EXTRACTION'):
            a715.extract_sections(text)

    def test_missing_or_duplicate_insertion_marker_is_rejected(self):
        text = self.fixture.decode('utf-8')
        for replacement in ('', a715.MARKER + '\n' + a715.MARKER):
            with self.subTest(replacement=replacement):
                with self.assertRaisesRegex(ValueError, 'INSERTION_MARKER_NOT_UNIQUE'):
                    self.altered_template(text.replace(a715.MARKER, replacement))

    def test_unreviewed_extra_launch_or_handle_duplication_is_rejected(self):
        text = self.fixture.decode('utf-8')
        for token, message in (('CreateProcessW(', 'PROCESS_LAUNCH_SITE'),
                               ('DuplicateHandle(', 'HANDLE_DUPLICATION')):
            with self.subTest(token=token):
                with self.assertRaisesRegex(ValueError, message):
                    self.altered_template(text + '\n' + token)

    def test_wfp_or_dynamic_loading_added_to_template_is_rejected(self):
        for token in ('FwpmEngineOpen0', 'LoadLibraryW', 'WinHttpOpen'):
            with self.subTest(token=token):
                with self.assertRaisesRegex(ValueError, 'FORBIDDEN_API_OR_SCOPE'):
                    self.altered_template(self.fixture.decode('utf-8') + '\n' + token)

    def test_cli_creates_exact_utf8_output(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'generated.cpp'
            with patch.object(sys, 'argv', ['extract', str(path)]), contextlib.redirect_stdout(io.StringIO()):
                a715.main()
            self.assertEqual(path.read_bytes(), self.generated.encode('utf-8'))

    def test_cli_refuses_to_overwrite_existing_output(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'existing.cpp'
            path.write_bytes(b'original')
            with patch.object(sys, 'argv', ['extract', str(path)]):
                with self.assertRaises(FileExistsError):
                    a715.main()
            self.assertEqual(path.read_bytes(), b'original')

    def test_cli_refuses_non_cpp_output(self):
        with patch.object(sys, 'argv', ['extract', 'not-source.exe']):
            with self.assertRaisesRegex(SystemExit, 'FRESH_CPP_OUTPUT_REQUIRED'):
                a715.main()


if __name__ == '__main__':
    unittest.main()

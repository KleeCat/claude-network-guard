"""Provenance/output safeguards only; runtime claims require Windows results."""
import contextlib
import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import a716_extract_cleanup_fixture as a716
import a717_fix10_cleanup_status_audit as a717
import a715_extract_fix9_windows_fixture as a715
import a73_repository_guardrails as guard


class CleanupFixtureProvenanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = a716.FIXTURE.read_bytes()
        cls.sources = {v: path.read_bytes() for v, (path, _) in a716.SOURCES.items()}
        cls.generated = {v: a716.generate(v, source, cls.fixture)
                         for v, source in cls.sources.items()}

    def changed_template(self, text, variant='fix10'):
        raw = text.encode('utf-8')
        with patch.object(a716, 'FIXTURE_SHA256', a716.sha256(raw)):
            return a716.generate(variant, self.sources[variant], raw)

    def test_source_pins_match_independent_scope_and_repository_audits(self):
        for variant, expected in (('fix9', a717.FIX9_SHA256), ('fix10', a717.FIX10_SHA256)):
            with self.subTest(variant=variant):
                path, pin = a716.SOURCES[variant]
                self.assertEqual(pin, expected)
                self.assertEqual(a716.sha256(self.sources[variant]), pin)
                repository_path = 'claude-network-guard-v3.1.4/wfp_lab/' + path.name
                self.assertEqual(guard.PINNED[repository_path], pin)

    def test_reviewed_common_fixture_pin(self):
        self.assertEqual(a716.sha256(self.fixture), a716.FIXTURE_SHA256)

    def test_helpers_are_exact_source_slices_for_both_variants(self):
        for variant, raw in self.sources.items():
            text = raw.decode('utf-8')
            chunks = a716.extract_sections(text)
            self.assertEqual(len(chunks), 4)
            for chunk, (start, end) in zip(chunks, a716.SECTIONS):
                with self.subTest(variant=variant, section=start):
                    self.assertEqual(chunk, text[text.index(start):text.index(end)])
                    self.assertEqual(self.generated[variant].count(chunk), 1)

    def test_same_fixture_body_except_variant_flag_and_exact_helpers(self):
        for variant in self.sources:
            helpers = '\n\n'.join(a716.extract_sections(self.sources[variant].decode('utf-8')))
            body = self.generated[variant].split('\n', 1)[1]
            self.assertEqual(body.replace(helpers, a716.MARKER).encode('utf-8'), self.fixture)

    def test_original_deadline_and_no_full_writer_entrypoint(self):
        for variant, generated in self.generated.items():
            with self.subTest(variant=variant):
                self.assertEqual(generated.count('constexpr DWORD kProbeTimeoutMs = 8000;'), 1)
                self.assertEqual(generated.count('int wmain('), 1)
                for symbol in a716.FORBIDDEN:
                    self.assertNotIn(symbol, generated)

    def test_generation_deterministic_and_original_a715_still_unchanged(self):
        for variant, raw in self.sources.items():
            self.assertEqual(a716.generate(variant, raw, self.fixture), self.generated[variant])
            self.assertEqual(a716.SOURCES[variant][0].read_bytes(), raw)
        a715.generate(a715.SOURCE.read_bytes(), a715.FIXTURE.read_bytes())

    def test_changed_source_and_wrong_variant_rejected(self):
        for variant, raw in self.sources.items():
            with self.subTest(variant=variant):
                with self.assertRaisesRegex(ValueError, 'SOURCE_HASH_MISMATCH'):
                    a716.generate(variant, raw + b'\n', self.fixture)
                other = 'fix9' if variant == 'fix10' else 'fix10'
                with self.assertRaisesRegex(ValueError, 'SOURCE_HASH_MISMATCH'):
                    a716.generate(variant, self.sources[other], self.fixture)

    def test_cleanup_gate_bypass_rejected_even_with_markers_preserved(self):
        raw = self.sources['fix10']
        changed = raw.replace(b'if (PinnedCleanupHasErrors(stopOnlyThisProbe, scopedJob))',
                              b'if (false && PinnedCleanupHasErrors(stopOnlyThisProbe, scopedJob))', 1)
        self.assertNotEqual(changed, raw)
        with self.assertRaisesRegex(ValueError, 'SOURCE_HASH_MISMATCH'):
            a716.generate('fix10', changed, self.fixture)

    def test_changed_fixture_rejected(self):
        with self.assertRaisesRegex(ValueError, 'FIXTURE_HASH_MISMATCH'):
            a716.generate('fix10', self.sources['fix10'], self.fixture + b'\n')

    def test_unknown_variant_cannot_select_arbitrary_file(self):
        with self.assertRaisesRegex(ValueError, 'ONLY_PINNED_FIX9_OR_FIX10'):
            a716.generate('../arbitrary.cpp', self.sources['fix10'], self.fixture)

    def test_duplicate_or_missing_source_boundary_rejected(self):
        text = self.sources['fix10'].decode('utf-8')
        for altered in (text + '\nstruct ProbeResult {', text.replace('struct ProbeResult {', 'struct Renamed {')):
            with self.assertRaisesRegex(ValueError, 'AMBIGUOUS_EXTRACTION'):
                a716.extract_sections(altered)

    def test_duplicate_or_missing_insertion_marker_rejected(self):
        text = self.fixture.decode('utf-8')
        for replacement in ('', a716.MARKER + '\n' + a716.MARKER):
            with self.assertRaisesRegex(ValueError, 'INSERTION_MARKER_NOT_UNIQUE'):
                self.changed_template(text.replace(a716.MARKER, replacement))

    def test_unreviewed_launch_and_handle_duplication_rejected(self):
        for token, message in (('CreateProcessW(', 'PROCESS_LAUNCH_SITE'),
                               ('DuplicateHandle(', 'HANDLE_DUPLICATION')):
            with self.subTest(token=token):
                with self.assertRaisesRegex(ValueError, message):
                    self.changed_template(self.fixture.decode('utf-8') + '\n' + token)

    def test_wfp_network_and_dynamic_loading_rejected(self):
        for token in ('FwpmEngineOpen0', 'WinHttpOpen', 'LoadLibraryW', 'TerminateJobObject'):
            with self.subTest(token=token):
                with self.assertRaisesRegex(ValueError, 'FORBIDDEN_API_OR_SCOPE'):
                    self.changed_template(self.fixture.decode('utf-8') + '\n' + token)

    def test_missing_wrapper_fence_rejected(self):
        for name in a716.WRAPPED_APIS:
            with self.subTest(api=name):
                with self.assertRaisesRegex(ValueError, 'WRAPPER_FENCE_INVALID'):
                    self.changed_template(self.fixture.decode('utf-8').replace('#undef ' + name + '\n', ''))

    def test_cli_creates_exact_output_for_each_variant(self):
        with tempfile.TemporaryDirectory() as directory:
            for variant in self.sources:
                path = Path(directory) / (variant + '.cpp')
                with patch.object(sys, 'argv', ['extract', variant, str(path)]), contextlib.redirect_stdout(io.StringIO()):
                    a716.main()
                self.assertEqual(path.read_bytes(), self.generated[variant].encode('utf-8'))

    def test_cli_existing_output_is_preserved(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'existing.cpp'
            path.write_bytes(b'original')
            with patch.object(sys, 'argv', ['extract', 'fix10', str(path)]):
                with self.assertRaises(FileExistsError):
                    a716.main()
            self.assertEqual(path.read_bytes(), b'original')

    def test_cli_non_source_output_and_unknown_variant_rejected(self):
        for args, message in ((['extract', 'fix10', 'not-source.exe'], 'FRESH_CPP_OUTPUT_REQUIRED'),
                               (['extract', 'arbitrary.cpp', 'out.cpp'], 'Usage:')):
            with patch.object(sys, 'argv', args):
                with self.assertRaisesRegex(SystemExit, message):
                    a716.main()


if __name__ == '__main__':
    unittest.main()

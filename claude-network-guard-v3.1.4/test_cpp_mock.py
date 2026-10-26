"""Linux-hosted C++ control-flow tests using surrogate, non-Windows WFP functions.

These tests verify only local source behavior (argument gating, session/transaction
lifecycle, failure rollback), NOT Win32 SDK compatibility or actual packet filters.
"""
from pathlib import Path
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent
SRC = ROOT / 'wfp_lab' / 'CNG-WfpLab.cpp'
FAKE = ROOT / 'offline_wfp_mock'

@unittest.skipUnless(sys.platform.startswith('linux'), 'Linux-only mock: never compile/run as Windows WFP')
class CppMockLifecycleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.compiler = shutil.which('g++') or shutil.which('clang++')
        if not cls.compiler:
            raise unittest.SkipTest('No Linux C++ compiler available; C++ lifecycle mock not run')
        cls.tmp = tempfile.TemporaryDirectory(prefix='cng-wfp-nonwindows-mock-')
        cls.binary = Path(cls.tmp.name) / 'lab-mock-elf'
        args = [cls.compiler, '-DCNG_ENABLE_LAB_APPLY', '-std=c++17', '-Wall', '-Wextra', '-Wpedantic',
                '-Werror', '-Wno-unknown-pragmas', '-I', str(FAKE),
                str(SRC), str(FAKE/'mock_sdk.cpp'), str(FAKE/'entrypoint.cpp'),
                '-o', str(cls.binary)]
        result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, timeout=30)
        if result.returncode:
            raise AssertionError(f'Linux surrogate compile failed: {result.stderr}')
        cls.dry_binary = Path(cls.tmp.name) / 'build-only-elf'
        dry_args = [arg for arg in args if arg != '-DCNG_ENABLE_LAB_APPLY']
        dry_args[dry_args.index(str(cls.binary))] = str(cls.dry_binary)
        dry_result = subprocess.run(dry_args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    text=True, timeout=30)
        if dry_result.returncode:
            raise AssertionError(f'Build-only surrogate compile failed: {dry_result.stderr}')

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def run_binary(self, args=(), stage=None, env_ok=True, answer=None):
        env = os.environ.copy()
        env.pop('CNG_MOCK_FAIL_STAGE', None)
        env.pop('CNG_VM_LAB', None)
        if stage: env['CNG_MOCK_FAIL_STAGE'] = stage
        if env_ok: env['CNG_VM_LAB'] = 'I_ACKNOWLEDGE_ISOLATED_VM'
        return subprocess.run([str(self.binary), *args], input=answer,
                              capture_output=True, text=True, env=env, timeout=10)

    def test_01_default_is_read_only(self):
        p = self.run_binary()
        self.assertEqual(p.returncode, 0)
        self.assertIn('No WFP operation performed.', p.stdout)
        self.assertNotIn('MOCK_ENGINE_OPEN', p.stderr)

    def test_02_unknown_flag_is_rejected(self):
        p = self.run_binary(('--lab-aply',))
        self.assertEqual(p.returncode, 2)
        self.assertIn('INVALID_ARGUMENT', p.stderr)
        self.assertNotIn('MOCK_ENGINE_OPEN', p.stderr)

    def test_03_extra_arguments_are_rejected(self):
        p = self.run_binary(('--lab-apply','--extra'))
        self.assertEqual(p.returncode, 2)
        self.assertNotIn('MOCK_ENGINE_OPEN', p.stderr)

    def test_04_missing_env_refuses_before_wfp(self):
        p = self.run_binary(('--lab-apply',), env_ok=False)
        self.assertEqual(p.returncode, 2)
        self.assertNotIn('MOCK_ENGINE_OPEN', p.stderr)

    def test_05_unrecognized_vm_refuses_before_wfp(self):
        p = self.run_binary(('--lab-apply',), stage='notvm')
        self.assertEqual(p.returncode, 2)
        self.assertNotIn('MOCK_ENGINE_OPEN', p.stderr)

    def test_06_missing_probe_refuses_before_wfp(self):
        p = self.run_binary(('--lab-apply',), stage='missing')
        self.assertEqual(p.returncode, 2)
        self.assertNotIn('MOCK_ENGINE_OPEN', p.stderr)

    def test_07_wrong_confirmation_refuses_before_wfp(self):
        p = self.run_binary(('--lab-apply',), answer='NO\n')
        self.assertEqual(p.returncode, 2)
        self.assertNotIn('MOCK_ENGINE_OPEN', p.stderr)

    def test_08_local_uuid_and_four_filter_commit(self):
        p = self.run_binary(('--lab-apply',), answer='LAB ONLY - NO CLAUDE\n')
        self.assertEqual(p.returncode, 0, p.stdout+p.stderr)
        self.assertIn('MOCK_ENGINE_OPEN dynamic=1', p.stderr)
        self.assertIn('MOCK_TRANSACTION_BEGIN', p.stderr)
        self.assertEqual(p.stderr.count('MOCK_FILTER_STAGED number='), 4)
        self.assertIn('MOCK_TRANSACTION_COMMIT filters=4', p.stderr)
        self.assertIn('MOCK_ENGINE_CLOSE dynamic=1 committed=4 cleanup=all', p.stderr)
        self.assertNotIn('MOCK_TRANSACTION_ABORT', p.stderr)
        self.assertIn('MOCK_SLEEP_SKIPPED', p.stderr)

    def test_09_no_engine_on_open_failure(self):
        p = self.run_binary(('--lab-apply',), stage='open', answer='LAB ONLY - NO CLAUDE\n')
        self.assertEqual(p.returncode, 2)
        self.assertIn('FwpmEngineOpen0 failed', p.stderr)
        self.assertNotIn('MOCK_ENGINE_CLOSE', p.stderr)

    def test_10_appid_failure_closes_session(self):
        p = self.run_binary(('--lab-apply',), stage='appid', answer='LAB ONLY - NO CLAUDE\n')
        self.assertEqual(p.returncode, 2)
        self.assertIn('MOCK_ENGINE_CLOSE dynamic=1 committed=0 cleanup=all', p.stderr)
        self.assertNotIn('MOCK_TRANSACTION_BEGIN', p.stderr)

    def test_11_begin_failure_closes_session(self):
        p = self.run_binary(('--lab-apply',), stage='begin', answer='LAB ONLY - NO CLAUDE\n')
        self.assertEqual(p.returncode, 2)
        self.assertIn('MOCK_ENGINE_CLOSE dynamic=1 committed=0 cleanup=all', p.stderr)
        self.assertNotIn('MOCK_TRANSACTION_ABORT', p.stderr)

    def test_12_bad_uuid_aborts_txn(self):
        p = self.run_binary(('--lab-apply',), stage='uuid', answer='LAB ONLY - NO CLAUDE\n')
        self.assertEqual(p.returncode, 2)
        self.assertIn('UuidCreate failed', p.stderr)
        self.assertIn('MOCK_TRANSACTION_ABORT', p.stderr)
        self.assertIn('MOCK_ENGINE_CLOSE dynamic=1 committed=0 cleanup=all', p.stderr)

    def test_13_sublayer_failure_aborts(self):
        p = self.run_binary(('--lab-apply',), stage='sublayer', answer='LAB ONLY - NO CLAUDE\n')
        self.assertEqual(p.returncode, 2)
        self.assertIn('MOCK_TRANSACTION_ABORT', p.stderr)
        self.assertNotIn('MOCK_TRANSACTION_COMMIT', p.stderr)

    def test_14_second_filter_failure_aborts(self):
        p = self.run_binary(('--lab-apply',), stage='filter2', answer='LAB ONLY - NO CLAUDE\n')
        self.assertEqual(p.returncode, 2)
        self.assertEqual(p.stderr.count('MOCK_FILTER_STAGED number='), 1)
        self.assertIn('MOCK_TRANSACTION_ABORT', p.stderr)
        self.assertNotIn('MOCK_TRANSACTION_COMMIT', p.stderr)

    def test_15_commit_failure_aborts(self):
        p = self.run_binary(('--lab-apply',), stage='commit', answer='LAB ONLY - NO CLAUDE\n')
        self.assertEqual(p.returncode, 2)
        self.assertEqual(p.stderr.count('MOCK_FILTER_STAGED number='), 4)
        self.assertIn('MOCK_TRANSACTION_ABORT', p.stderr)
        self.assertNotIn('MOCK_TRANSACTION_COMMIT filters=4', p.stderr)

    def test_17_build_only_binary_has_no_write_path(self):
        env = os.environ.copy()
        env['CNG_VM_LAB'] = 'I_ACKNOWLEDGE_ISOLATED_VM'
        p = subprocess.run([str(self.dry_binary), '--lab-apply'],
                           input='LAB ONLY - NO CLAUDE\n', capture_output=True,
                           text=True, env=env, timeout=10)
        self.assertEqual(p.returncode, 2)
        self.assertIn('APPLY_DISABLED_IN_BUILD', p.stderr)
        self.assertNotIn('MOCK_ENGINE_OPEN', p.stderr)

    def test_18_build_only_default_dry_run(self):
        p = subprocess.run([str(self.dry_binary)], capture_output=True,
                           text=True, timeout=10)
        self.assertEqual(p.returncode, 0)
        self.assertIn('BUILD-ONLY executable cannot apply WFP policies', p.stdout)
        self.assertNotIn('MOCK_ENGINE_OPEN', p.stderr)

    def test_19_mock_runtime_verifies_all_filter_shapes(self):
        p = self.run_binary(('--lab-apply',), answer='LAB ONLY - NO CLAUDE\n')
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(p.stderr.count('MOCK_FILTER_SHAPE_VERIFIED index='), 4)
        self.assertNotIn('MOCK_FILTER_CONDITION_REJECTED', p.stderr)

    def test_16_no_real_windows_api_loaded(self):
        p = subprocess.run(['file', str(self.binary)], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0)
        self.assertIn('ELF', p.stdout)
        # C++ linked against surrogate functions; no Windows WFP DLL is involved.
        self.assertNotIn('Fwpuclnt.dll', p.stdout)

if __name__=='__main__':
    unittest.main(verbosity=2)

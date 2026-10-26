"""Mutation tests: prove the offline mock rejects wrongly assembled filters.

All compiled binaries are ELF with NON-WINDOWS surrogate APIs. These tests do
not issue network calls, install filters, or validate Windows SDK compatibility.
"""
from pathlib import Path
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent
SOURCE = (ROOT / 'wfp_lab' / 'CNG-WfpLab.cpp').read_text(encoding='utf-8')
MOCK = ROOT / 'offline_wfp_mock'

@unittest.skipUnless(sys.platform.startswith('linux'), 'Linux surrogate tests only')
class WrongFilterMutationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.compiler = shutil.which('g++') or shutil.which('clang++')
        if not cls.compiler:
            raise unittest.SkipTest('No C++ compiler')

    def assert_detected(self, original, replacement):
        self.assertIn(original, SOURCE)
        altered = SOURCE.replace(original, replacement, 1)
        self.assertNotEqual(altered, SOURCE)
        with tempfile.TemporaryDirectory(prefix='cng-mutation-') as temp:
            path = Path(temp) / 'altered.cpp'
            exe = Path(temp) / 'altered-ELF'
            path.write_text(altered, encoding='utf-8')
            cmd = [self.compiler, '-DCNG_ENABLE_LAB_APPLY', '-std=c++17',
                   '-Wall', '-Wextra', '-Wpedantic', '-Werror',
                   '-Wno-unknown-pragmas', '-I', str(MOCK), str(path),
                   str(MOCK/'mock_sdk.cpp'), str(MOCK/'entrypoint.cpp'),
                   '-o', str(exe)]
            built = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            self.assertEqual(built.returncode, 0, built.stderr)
            env = os.environ.copy()
            env['CNG_VM_LAB'] = 'I_ACKNOWLEDGE_ISOLATED_VM'
            tested = subprocess.run([str(exe), '--lab-apply'],
                                    input='LAB ONLY - NO CLAUDE\n',
                                    capture_output=True, text=True, env=env,
                                    timeout=10)
            self.assertEqual(tested.returncode, 2)
            self.assertIn('MOCK_FILTER_CONDITION_REJECTED', tested.stderr)
            self.assertIn('MOCK_TRANSACTION_ABORT', tested.stderr)
            self.assertNotIn('MOCK_TRANSACTION_COMMIT filters=4', tested.stderr)

    def test_01_wrong_proxy_port(self):
        self.assert_detected('constexpr UINT16 kProxyPort = 7898;',
                             'constexpr UINT16 kProxyPort = 7897;')

    def test_02_wrong_allowed_ipv4(self):
        self.assert_detected('constexpr UINT32 kLoopbackV4 = 0x7F000001;',
                             'constexpr UINT32 kLoopbackV4 = 0x7F000002;')

    def test_03_wrong_protocol(self):
        self.assert_detected('constexpr UINT8 kTcp = 6;',
                             'constexpr UINT8 kTcp = 17;')

    def test_04_wrong_app_identity_field(self):
        self.assert_detected('c.fieldKey = FWPM_CONDITION_ALE_APP_ID;',
                             'c.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;')

    def test_05_wrong_ipv6_layer(self):
        self.assert_detected('AddBlock(s, FWPM_LAYER_ALE_AUTH_CONNECT_V6, sublayerKey,',
                             'AddBlock(s, FWPM_LAYER_ALE_AUTH_CONNECT_V4, sublayerKey,')

    def test_06_wrong_negation_comparison(self):
        self.assert_detected('c.matchType = FWP_MATCH_NOT_EQUAL;',
                             'c.matchType = FWP_MATCH_EQUAL;')

    def test_07_wrong_filter_sublayer(self):
        self.assert_detected('filter.subLayerKey = sublayer;',
                             'filter.subLayerKey = sublayer; filter.subLayerKey.Data1 ^= 1;')

    def test_08_soft_block_flag_is_rejected(self):
        self.assert_detected('filter.flags = 0;',
                             'filter.flags = FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT;')

if __name__ == '__main__':
    unittest.main(verbosity=2)

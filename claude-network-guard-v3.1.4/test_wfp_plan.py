import pathlib
import random
import unittest

from wfp_plan import LAB_FILTERS, expected_result

ROOT = pathlib.Path(__file__).resolve().parent
CPP = (ROOT / 'wfp_lab' / 'CNG-WfpLab.cpp').read_text(encoding='utf-8')
BUILD = (ROOT / 'wfp_lab' / 'BUILD-LAB-ONLY.ps1').read_text(encoding='utf-8')

class LabPlanTests(unittest.TestCase):
    def test_four_filters_only(self): self.assertEqual(4, len(LAB_FILTERS))
    def test_two_ipv_families(self): self.assertEqual(['ALE_AUTH_CONNECT_V4'] * 3 + ['ALE_AUTH_CONNECT_V6'], [f.layer for f in LAB_FILTERS])
    def test_all_block_actions(self): self.assertTrue(all(f.action == 'BLOCK' for f in LAB_FILTERS))
    def test_executable_specific(self): self.assertTrue(all(any('APP_ID ==' in c for c in f.conditions) for f in LAB_FILTERS))
    def test_exclusions(self): self.assertEqual({'REMOTE_IPV4 != 127.0.0.1', 'REMOTE_PORT != 7898', 'IP_PROTOCOL != TCP'}, {f.conditions[1] for f in LAB_FILTERS[:3]})
    def test_loopback_tcp(self): self.assertEqual('NO_BLOCK_RULE_MATCH', expected_result('CNG-LabProbe.exe', '127.0.0.1', 7898, 'TCP'))
    def test_wrong_ipv4(self): self.assertEqual('BLOCK', expected_result('CNG-LabProbe.exe', '1.1.1.1', 7898, 'TCP'))
    def test_wrong_port(self): self.assertEqual('BLOCK', expected_result('CNG-LabProbe.exe', '127.0.0.1', 7897, 'TCP'))
    def test_udp(self): self.assertEqual('BLOCK', expected_result('CNG-LabProbe.exe', '127.0.0.1', 7898, 'UDP'))
    def test_ipv6(self): self.assertEqual('BLOCK', expected_result('CNG-LabProbe.exe', '::1', 7898, 'TCP'))
    def test_mapped_ipv6(self): self.assertEqual('BLOCK', expected_result('CNG-LabProbe.exe', '::ffff:127.0.0.1', 7898, 'TCP'))
    def test_not_enrolled(self): self.assertEqual('OUT_OF_SCOPE', expected_result('Claude.exe', '127.0.0.1', 7898, 'TCP'))
    def test_invalid(self): self.assertEqual('INVALID_NUMERIC_ADDRESS', expected_result('CNG-LabProbe.exe', 'example.com', 7898, 'TCP'))
    def test_randomized_policy_property(self):
        r = random.Random(20261024)
        for _ in range(2000):
            address = r.choice(['127.0.0.1','127.0.0.2','1.1.1.1','198.18.0.44','::1','2001:2::e'])
            port = r.choice([0,80,443,7897,7898,65535])
            proto = r.choice(['tcp','udp','icmp'])
            actual = expected_result('CNG-LabProbe.exe', address, port, proto)
            self.assertEqual('NO_BLOCK_RULE_MATCH' if (address == '127.0.0.1' and port == 7898 and proto == 'tcp') else 'BLOCK', actual)

class SourceSafetyChecks(unittest.TestCase):
    def test_dynamic_session(self): self.assertIn('FWPM_SESSION_FLAG_DYNAMIC', CPP)
    def test_cleanup(self): self.assertIn('FwpmEngineClose0(engine)', CPP)
    def test_app_identity(self): self.assertIn('FwpmGetAppIdFromFileName0', CPP)
    def test_lab_path_only(self): self.assertIn('CNG-Lab\\\\CNG-LabProbe.exe', CPP)
    def test_virtual_machine_guard(self):
        guard = CPP.split("void RequireHyperVGuest() {", 1)[1].split("\n}", 1)[0]
        self.assertIn('BiosValue(L"SystemManufacturer") != L"microsoft corporation"', guard)
        self.assertIn('BiosValue(L"SystemProductName") != L"virtual machine"', guard)
        self.assertIn("throw std::runtime_error", guard)
        preconditions = CPP.split("void VerifyLabOnlyPreconditions(", 1)[1].split("\n}", 1)[0]
        self.assertIn("RequireHyperVGuest();", preconditions)
        entry = CPP.split("int wmain(", 1)[1]
        self.assertLess(entry.index("VerifyLabOnlyPreconditions(path);"), entry.index("ApplyTemporaryFilters(path);"))
        self.assertIn("RRF_RT_REG_SZ", CPP)
    def test_explicit_ack(self): self.assertIn('LAB ONLY - NO CLAUDE', CPP)
    def test_env_ack(self): self.assertIn('I_ACKNOWLEDGE_ISOLATED_VM', CPP)
    def test_no_allow_filter(self): self.assertNotIn('FWP_ACTION_PERMIT', CPP)
    def test_no_persistent_flags(self): self.assertNotIn('FWPM_FILTER_FLAG_PERSISTENT', CPP)
    def test_no_persistent_sublayer(self): self.assertNotIn('FWPM_SUBLAYER_FLAG_PERSISTENT', CPP)
    def test_appid_condition(self): self.assertIn('FWPM_CONDITION_ALE_APP_ID', CPP)
    def test_both_layers(self):
        self.assertIn('FWPM_LAYER_ALE_AUTH_CONNECT_V4', CPP)
        self.assertIn('FWPM_LAYER_ALE_AUTH_CONNECT_V6', CPP)
    def test_build_does_not_execute(self):
        self.assertNotIn('--lab-apply', BUILD.split("Write-Host 'BUILD COMPLETE")[0])
    def test_no_real_claude_paths(self):
        for token in (r'\\WindowsApps\\Claude_', r'\\npm\\node_modules\\@anthropic-ai'):
            self.assertNotIn(token, CPP)

if __name__ == '__main__': unittest.main(verbosity=2)

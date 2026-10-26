"""v3.1.1 regression assertions. STATIC ONLY; do not call WFP or network."""
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parent
WFP=(ROOT/'wfp_lab/CNG-WfpLab.cpp').read_text(encoding='utf-8')
PROBE=(ROOT/'wfp_lab/CNG-LabProbe.cpp').read_text(encoding='utf-8')
BUILD=(ROOT/'wfp_lab/BUILD-AND-DRYRUN-VM-ONLY.ps1').read_text(encoding='utf-8')
LEGACY=(ROOT/'wfp_lab/BUILD-LAB-ONLY.ps1').read_text(encoding='utf-8')

class TransactionAndSafetyTests(unittest.TestCase):
    def test_atomic_begin(self): self.assertIn('FwpmTransactionBegin0', WFP)
    def test_atomic_commit(self): self.assertIn('txn.Commit()', WFP)
    def test_abort_on_error(self): self.assertIn('FwpmTransactionAbort0(engine)', WFP)
    def test_transaction_before_sublayer(self): self.assertLess(WFP.index('WfpTransaction txn(s.engine)'), WFP.index('FwpmSubLayerAdd0(s.engine'))
    def test_commit_after_four_filters(self): self.assertLess(WFP.index('L"LAB block all IPv6"'), WFP.index('txn.Commit()'))
    def test_only_dynamic(self): self.assertIn('FWPM_SESSION_FLAG_DYNAMIC', WFP)
    def test_no_permit_filters(self): self.assertNotIn('FWP_ACTION_PERMIT', WFP)
    def test_probe_rejects_public_targets(self):
        self.assertIn('LOOPBACK_ONLY: public/non-loopback target refused', PROBE)
        self.assertIn('0x7F000000UL', PROBE)
        self.assertIn('if (!loopbackOnly)', PROBE)
    def test_probe_no_dns(self): self.assertIn('AI_NUMERICHOST | AI_NUMERICSERV', PROBE)
    def test_probe_checks_before_socket(self): self.assertLess(PROBE.index('if (!loopbackOnly)'), PROBE.index('sock = socket('))
    def test_build_vm_guard(self): self.assertIn('VM_ONLY_ABORT:', BUILD)
    def test_build_does_not_apply_filters(self): self.assertNotIn('--lab-apply', BUILD.replace('Does not invoke --lab-apply', ''))
    def test_build_confirms_dryrun(self): self.assertIn('No WFP operation performed', BUILD)
    def test_build_has_no_firewall_mutations(self):
        for bad in ('New-NetFirewallRule', 'Set-NetFirewallRule', 'FwpmFilterAdd0', 'Enable-NetFirewallRule'):
            self.assertNotIn(bad, BUILD)
    def test_old_entrypoint_delegates_safely(self): self.assertIn('BUILD-AND-DRYRUN-VM-ONLY.ps1', LEGACY)
    def test_wfp_failure_codes(self): self.assertIn('status 0x', WFP)
    def test_buildonly_gates_wfp_write(self):
        self.assertIn('#if defined(CNG_ENABLE_LAB_APPLY)', WFP)
        self.assertIn('APPLY_DISABLED_IN_BUILD:', WFP)
    def test_compilation_api_path_is_object_only(self):
        self.assertIn('/DCNG_ENABLE_LAB_APPLY /c', BUILD)
        self.assertIn('CNG-WfpApi-CompileOnly.obj', BUILD)
        self.assertNotIn('/DCNG_ENABLE_LAB_APPLY /c "/Fe:', BUILD)
    def test_fresh_build_removes_old_outputs(self):
        self.assertIn('Remove-Item -LiteralPath $wfpExe,$probeExe,$apiObj', BUILD)
    def test_filter_defaults_to_hard_block(self):
        self.assertIn('filter.flags = 0;', WFP)
        self.assertIn('omit FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT', WFP)
    def test_build_uses_same_temp_path_api_as_wfp_source(self):
        self.assertIn('[IO.Path]::GetTempPath()', BUILD)
        self.assertNotIn("Join-Path $env:TEMP 'CNG-Lab'", BUILD)


if __name__=='__main__': unittest.main(verbosity=2)

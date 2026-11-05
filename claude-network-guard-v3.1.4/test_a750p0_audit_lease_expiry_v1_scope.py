import copy
from pathlib import Path
import unittest
import a750p0_audit_lease_expiry_v1_scope as scope
# The CI command for this module also discovers the data-only replay tests.
from test_a750p0_audit_lease_expiry_v1_evidence import EvidenceTests

class SourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):cls.sources=scope.load()
    def test_reviewed_exact_sources(self):self.assertEqual(scope.audit(self.sources),())
    def test_all_frozen_are_independently_pinned(self):
        self.assertGreaterEqual(len(scope.FROZEN_SHA256),46)
        for name in scope.FROZEN_SHA256:
            with self.subTest(name=name):
                changed=dict(self.sources);changed[name]+=b'\n'
                self.assertIn('FROZEN_SOURCE_CHANGED:'+name,scope.audit(changed))
    def test_original_core_cannot_change(self):
        changed=dict(self.sources);changed[scope.WATCHDOG]=changed[scope.WATCHDOG].replace(b"$reason='LeaseExpired'",b"$reason='NormalStop'",1)
        self.assertIn('ORIGINAL_WATCHDOG_CORE_CHANGED',scope.audit(changed))
    def test_exact_new_bytes_required(self):
        for n in scope.NEW_SCRIPTS:
            changed=dict(self.sources);changed[n]+=b'\n# unreviewed\n'
            self.assertIn('UNREVIEWED_SOURCE_BYTES:'+n,scope.audit(changed))
    def test_network_or_scope_widening_rejected(self):
        for value,label in ((b'\nSet-VMNetworkAdapter -VMId x\n','NETWORK_OR_PROXY_MUTATION'),(b'\n$ProductionReady=$true\n','BROAD_TRUE_CLAIM'),(b'\nGet-WinEvent -LogName Security\n','WFP_OR_EVENT_API'),(b'\nauditpol /set /category:*\n','ALTERNATE_POLICY_WRITE'),(b'\nInvoke-Expression x\n','DYNAMIC_COMMAND_EVALUATION')):
            changed=dict(self.sources);changed[scope.HOST]+=value
            self.assertIn(label+':'+scope.HOST,scope.audit(changed))
    def test_source_missing_and_encoding(self):
        changed=dict(self.sources);del changed[scope.GUEST];self.assertIn('SOURCE_MISSING:'+scope.GUEST,scope.audit(changed))
        changed=dict(self.sources);changed[scope.GUEST]=b'\xff';self.assertIn('SOURCE_ENCODING:'+scope.GUEST,scope.audit(changed))
    def test_data_only_modules_have_no_effectful_imports(self):
        import ast
        for name in ('a750p0_audit_lease_expiry_v1_scope.py','a750p0_audit_lease_expiry_v1_evidence.py'):
            tree=ast.parse(Path(name).read_text())
            imports=[n.module for n in ast.walk(tree) if isinstance(n,ast.ImportFrom)]+[a.name for n in ast.walk(tree) if isinstance(n,ast.Import) for a in n.names]
            self.assertFalse(set(imports)&{'subprocess','socket','ctypes','paramiko','requests','win32api'})
if __name__=='__main__':unittest.main()

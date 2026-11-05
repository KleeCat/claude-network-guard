"""Read-only scope/literal-pin regression tests; no Guest or mutable self pin."""
import ast
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import a750p0_udp_tail_scope as s


class ScopeTests(unittest.TestCase):
    def test_default_is_lazy_unpassed_even_with_nonexistent_root(self):
        with patch.object(s,"read",side_effect=AssertionError("default read")):
            report=s.report(root=Path("/nonexistent"))
        self.assertFalse(report["passed"])
        self.assertFalse(report["source_checked"])
        self.assertEqual(report["files_read"],0)

    def test_historical29_are_literal_and_match_frozen_source_authority(self):
        tree=ast.parse((s.ROOT/"a750p0_connection_failure_audit_v1_scope.py").read_text())
        expected={}
        for node in tree.body:
            if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id in ("FROZEN_SHA256","REVIEWED_SCRIPT_SHA256") for t in node.targets):
                expected.update(ast.literal_eval(node.value))
        self.assertEqual(len(expected),29)
        self.assertEqual(s.FROZEN_SHA256,expected)
        for name,pin in expected.items():
            self.assertEqual(s.digest(s.read(s.ROOT/name)),pin,name)

    def test_original_probe_and_static_helper_support_are_pinned(self):
        self.assertIn("wfp_lab/CNG-LabProbe-Diagnostic-V2.cpp",s.SUPPORT_SHA256)
        for name,pin in s.SUPPORT_SHA256.items():
            self.assertEqual(s.digest(s.read(s.ROOT/name)),pin,name)

    def test_self_scope_and_workflow_are_only_outer_pins(self):
        self.assertEqual(set(s.OUTER_PIN_FILES),{"a750p0_udp_tail_scope.py","test_a750p0_udp_tail_scope.py","../.github/workflows/cng-v314-a750p0-candidate-source-contract.yml"})
        self.assertFalse(set(s.OUTER_PIN_FILES)&(set(s.FROZEN_SHA256)|set(s.NEW_SHA256)|set(s.SUPPORT_SHA256)))
        self.assertEqual(len(s.NEW_SHA256),7)
        self.assertIn("a750p0_udp_tail_review.py",s.NEW_SHA256)
        self.assertIn("wfp_lab/A750P0-UDP-TAIL-DIAGNOSTIC-V1-GUEST.ps1",s.NEW_SHA256)

    def test_unfinalized_pin_cannot_pass_by_hashing_moving_file(self):
        with patch.object(s,"FROZEN_SHA256",{"old":s.digest(b"old")}),patch.object(s,"SUPPORT_SHA256",{}),patch.object(s,"NEW_SHA256",{"new":"PENDING"}),patch.object(s,"OUTER_PIN_FILES",("outer",)):
            findings=s.audit_bytes({"old":b"old","new":b"moving","outer":b"outer"},outer_pins={"outer":s.digest(b"outer")})
        self.assertEqual(findings,("PIN_PENDING:new",))

    def test_fixed_pins_detect_history_and_new_source_mutation(self):
        files={"old":b"old","new":b"new","outer":b"outer"}
        with patch.object(s,"FROZEN_SHA256",{"old":s.digest(b"old")}),patch.object(s,"SUPPORT_SHA256",{}),patch.object(s,"NEW_SHA256",{"new":s.digest(b"new")}),patch.object(s,"OUTER_PIN_FILES",("outer",)):
            self.assertEqual(s.audit_bytes(files,outer_pins={"outer":s.digest(b"outer")}),())
            for name in files:
                changed={**files,name:files[name]+b"!"}
                self.assertTrue(s.audit_bytes(changed,outer_pins={"outer":s.digest(b"outer")}))
            self.assertIn("OUTER_PINS_REQUIRED",s.audit_bytes(files))
            self.assertIn("OUTER_PIN_INVALID:outer",s.audit_bytes(files,outer_pins={"outer":True}))

    def test_no_symlinks_or_nonfiles(self):
        with tempfile.TemporaryDirectory(prefix="udp-tail-review-v1-scope-") as folder:
            directory=Path(folder);file=directory/"ordinary";file.write_bytes(b"old")
            self.assertEqual(s.read(file),b"old")
            with self.assertRaises(ValueError):s.read(directory)
            link=directory/"link"
            try:link.symlink_to(file)
            except (OSError,NotImplementedError):return
            with self.assertRaises(ValueError):s.read(link)

    def test_check_source_rejects_missing_files_without_creating_them(self):
        with tempfile.TemporaryDirectory(prefix="udp-tail-review-v1-scope-") as folder:
            root=Path(folder)
            report=s.report(check_source=True,root=root)
            self.assertFalse(report["passed"])
            self.assertTrue(report["source_checked"])
            self.assertEqual(list(root.iterdir()),[])
            self.assertGreater(len(report["findings"]),29)


if __name__=="__main__":unittest.main()

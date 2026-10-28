"""Synthetic-only regression tests for CNG A7.3 repository guardrails."""
import hashlib
import unittest
from unittest.mock import patch

import a73_repository_guardrails as guard


class RepositoryPreflightTests(unittest.TestCase):
    def setUp(self):
        self.fix5 = ("\n".join(guard.REQUIRED_LAB_BARRIERS) + "\n").encode()
        self.fix6 = ("\n".join(guard.REQUIRED_LAB_BARRIERS) + "\n" +
                     "\n".join(guard.REQUIRED_FIX6_EXTRA) + "\n").encode()
        self.fix7 = ("\n".join(guard.REQUIRED_LAB_BARRIERS) + "\n" +
                     "\n".join(guard.REQUIRED_FIX7_EXTRA) + "\n").encode()
        self.fix8 = ("\n".join(guard.REQUIRED_LAB_BARRIERS) + "\n" +
                     "\n".join(guard.REQUIRED_FIX8_EXTRA) + "\n").encode()
        self.fix9 = ("\n".join(guard.REQUIRED_LAB_BARRIERS) + "\n" +
                     "\n".join(guard.REQUIRED_FIX9_EXTRA) + "\n").encode()
        self.fix10 = ("\n".join(guard.REQUIRED_LAB_BARRIERS) + "\n" +
                      "\n".join(guard.REQUIRED_FIX10_EXTRA) + "\n").encode()
        self.fix11 = ("\n".join(guard.REQUIRED_LAB_BARRIERS) + "\n" +
                      "\n".join(guard.REQUIRED_FIX11_EXTRA) + "\n").encode()
        self.workflow = ("name: fixture\non:\n  workflow_dispatch:\n"
                         "permissions:\n  contents: read\njobs:\n"
                         "  static:\n    runs-on: ubuntu-24.04\n").encode()
        self.fix6_workflow = self.workflow + (
            b"FIX6_READONLY_EXE_NO_WFP_WRITER_IMPORTS_PASSED\n"
            b"FIX6_PE_INSPECTION_COMPLETE_NO_EXE_EXECUTION\n"
            b"FIX6_NO_EXE_EXECUTED_NO_BINARY_UPLOADED\n"
        )
        self.fix7_workflow = self.workflow + (
            b"A79_FIX7_BOTH_WINDOWS_CONFIGURATIONS_COMPILED_NO_EXE_EXECUTION\n"
            b"A79_READONLY_EXE_HAS_NO_LISTED_WFP_WRITE_IMPORTS\n"
            b"A79_GATED_EXE_NOT_RUN_AND_NOT_UPLOADED\n"
        )
        self.fix8_workflow = self.workflow + (
            b"A710_BOTH_FIX8_WINDOWS_CONFIGURATIONS_COMPILE_ONLY_SUCCESS\n"
            b"A710_READONLY_PE_NO_WFP_WRITE_IMPORTS\n"
            b"A710_GATED_PE_IMPORTS_PRESENT_NOT_EXECUTED_NOT_UPLOADED\n"
            b"A710_WINDOWS_EXACT_DELTA_AUDIT_PASSED\n"
        )
        self.fix9_workflow = self.workflow + (
            b"A714_FIX9_WINDOWS_TWO_MODES_COMPILED_ONLY_NO_BINARY_EXECUTION\n"
            b"A714_READONLY_EXE_NO_WFP_WRITER_OR_JOB_IMPORTS\n"
            b"A714_LAB_GATED_JOB_AND_WFP_IMPORTS_PRESENT_BUT_NEVER_EXECUTED\n"
            b"A714_NO_FIX9_BINARY_UPLOADED_OR_RUN\n"
        )
        self.fix10_workflow = self.workflow + (
            b"A717_FIX10_TWO_WINDOWS_MODES_COMPILED_ONLY\n"
            b"A717_READONLY_NO_WFP_OR_JOB_IMPORTS\n"
            b"A717_FIX10_GATED_PE_CHECKED_NOT_EXECUTED\n"
            b"A717_NO_WFP_BINARY_UPLOADED_OR_RUN\n"
            b"A716_FIXTURE_NO_WFP_OR_NETWORK_IMPORTS\n"
        )
        self.fix11_workflow = self.workflow + ("\n".join(guard.REQUIRED_FIX11_WORKFLOW_MARKERS) + "\n").encode()
        self.a719_workflow = self.workflow + ("\n".join(guard.REQUIRED_A719_WORKFLOW_MARKERS) + "\n").encode()
        self.a720_workflow = self.workflow + ("\n".join(guard.REQUIRED_A720_WORKFLOW_MARKERS) + "\n").encode()
        self.a721_workflow = self.workflow + ("\n".join(guard.REQUIRED_A721_WORKFLOW_MARKERS) + "\n").encode()
        self.a722_workflow = self.workflow + ("\n".join(guard.REQUIRED_A722_WORKFLOW_MARKERS) + "\n").encode()
        self.a723_workflow = self.workflow + ("\n".join(guard.REQUIRED_A723_WORKFLOW_MARKERS) + "\n").encode()
        self.a724_workflow = self.workflow + ("\n".join(guard.REQUIRED_A724_WORKFLOW_MARKERS) + "\n").encode()
        self.a725_workflow = self.workflow + ("\n".join(guard.REQUIRED_A725_WORKFLOW_MARKERS) + "\n").encode()
        self.a726_workflow = self.workflow + ("\n".join(guard.REQUIRED_A726_WORKFLOW_MARKERS) + "\n").encode()
        self.a727_workflow = self.workflow + ("\n".join(guard.REQUIRED_A727_WORKFLOW_MARKERS) + "\n").encode()
        self.a728_workflow = self.workflow + ("\n".join(guard.REQUIRED_A728_WORKFLOW_MARKERS) + "\n").encode()
        self.a729_workflow = self.workflow + ("\n".join(guard.REQUIRED_A729_WORKFLOW_MARKERS) + "\n").encode()
        self.a730_workflow = self.workflow + ("\n".join(guard.REQUIRED_A730_WORKFLOW_MARKERS) + "\n").encode()
        self.a731_workflow = self.workflow + ("\n".join(guard.REQUIRED_A731_WORKFLOW_MARKERS) + "\n").encode()
        self.a732_workflow = self.workflow + ("\n".join(guard.REQUIRED_A732_WORKFLOW_MARKERS) + "\n").encode()
        self.a733_workflow = self.workflow + ("\n".join(guard.REQUIRED_A733_WORKFLOW_MARKERS) + "\n").encode()
        self.files = {
            guard.FIX5: self.fix5, guard.FIX6: self.fix6,
            guard.FIX7: self.fix7, guard.FIX8: self.fix8,
            guard.FIX9: self.fix9, guard.FIX10: self.fix10,
            guard.FIX11: self.fix11,
        }
        self.files.update({name: self.workflow for name in guard.REQUIRED_WORKFLOWS})
        self.files[guard.FIX6_WORKFLOW] = self.fix6_workflow
        self.files[guard.FIX7_WORKFLOW] = self.fix7_workflow
        self.files[guard.FIX8_WORKFLOW] = self.fix8_workflow
        self.files[guard.FIX9_WORKFLOW] = self.fix9_workflow
        self.files[guard.FIX10_WORKFLOW] = self.fix10_workflow
        self.files[guard.FIX11_WORKFLOW] = self.fix11_workflow
        self.files[guard.A719_WORKFLOW] = self.a719_workflow
        self.files[guard.A720_WORKFLOW] = self.a720_workflow
        self.files[guard.A721_WORKFLOW] = self.a721_workflow
        self.files[guard.A722_WORKFLOW] = self.a722_workflow
        self.files[guard.A723_WORKFLOW] = self.a723_workflow
        self.files[guard.A724_WORKFLOW] = self.a724_workflow
        self.files[guard.A725_WORKFLOW] = self.a725_workflow
        self.files[guard.A726_WORKFLOW] = self.a726_workflow
        self.files[guard.A727_WORKFLOW] = self.a727_workflow
        self.files[guard.A728_WORKFLOW] = self.a728_workflow
        self.files[guard.A729_WORKFLOW] = self.a729_workflow
        self.files[guard.A730_WORKFLOW] = self.a730_workflow
        self.files[guard.A731_WORKFLOW] = self.a731_workflow
        self.files[guard.A732_WORKFLOW] = self.a732_workflow
        self.files[guard.A733_WORKFLOW] = self.a733_workflow
        self.good_hashes = {
            guard.FIX5: hashlib.sha256(self.fix5).hexdigest().upper(),
            guard.FIX6: hashlib.sha256(self.fix6).hexdigest().upper(),
            guard.FIX7: hashlib.sha256(self.fix7).hexdigest().upper(),
            guard.FIX8: hashlib.sha256(self.fix8).hexdigest().upper(),
            guard.FIX9: hashlib.sha256(self.fix9).hexdigest().upper(),
            guard.FIX10: hashlib.sha256(self.fix10).hexdigest().upper(),
            guard.FIX11: hashlib.sha256(self.fix11).hexdigest().upper(),
        }

    def audit(self, files=None):
        with patch.dict(guard.PINNED, self.good_hashes, clear=True):
            return guard.audit_text_files(self.files if files is None else files)

    def expect(self, expected_code, files=None):
        findings = self.audit(files)
        self.assertIn(expected_code, [f.code for f in findings])
        return findings


    def test_fix11_missing_or_changed_refused(self):
        files = dict(self.files)
        del files[guard.FIX11]
        self.expect("PINNED_SOURCE_MISSING", files)
        files[guard.FIX11] = self.fix11 + b"extra"
        self.expect("PINNED_SOURCE_HASH_CHANGED", files)

    def test_fix11_workflow_missing_or_upload_refused(self):
        files = dict(self.files)
        del files[guard.FIX11_WORKFLOW]
        self.expect("REQUIRED_WORKFLOW_MISSING", files)
        files[guard.FIX11_WORKFLOW] = self.fix11_workflow + b"uses: actions/upload-artifact@v4\n"
        self.expect("FIX11_EXE_ARTIFACT_UPLOAD_FOUND", files)

    def test_fix11_gate_marker_missing_refused(self):
        files = dict(self.files)
        files[guard.FIX11] = self.fix11.replace(
            b"FIX11: post-I/O completion gate", b"REMOVED", 1)
        self.expect("FIX11_POST_IO_DEADLINE_GUARD_MISSING", files)

    def test_fix11_workflow_marker_missing_refused(self):
        files = dict(self.files)
        name = guard.REQUIRED_FIX11_WORKFLOW_MARKERS[0].encode()
        files[guard.FIX11_WORKFLOW] = self.fix11_workflow.replace(name, b"REMOVED")
        self.expect("FIX11_COMPILE_ONLY_SAFETY_CHECK_MISSING", files)


    def test_a719_missing_required_workflow_denied(self):
        files = dict(self.files)
        del files[guard.A719_WORKFLOW]
        self.expect("REQUIRED_WORKFLOW_MISSING", files)

    def test_a719_upload_artifact_refused(self):
        files = dict(self.files)
        files[guard.A719_WORKFLOW] += b"\nuses: actions/upload-artifact@v4\n"
        self.expect("A719_FIXTURE_ARTIFACT_UPLOAD_FOUND", files)

    def test_a719_scope_marker_missing_refused(self):
        files = dict(self.files)
        marker = guard.REQUIRED_A719_WORKFLOW_MARKERS[0].encode()
        files[guard.A719_WORKFLOW] = self.a719_workflow.replace(marker, b"REMOVED", 1)
        self.expect("A719_WINDOWS_SCOPE_SAFETY_CHECK_MISSING", files)


    def test_a720_workflow_absent_denied(self):
        files = dict(self.files)
        del files[guard.A720_WORKFLOW]
        self.expect("REQUIRED_WORKFLOW_MISSING", files)

    def test_a720_artifact_upload_denied(self):
        files = dict(self.files)
        files[guard.A720_WORKFLOW] += b"\nuses: actions/upload-artifact@v4\n"
        self.expect("A720_FIXTURE_ARTIFACT_UPLOAD_FOUND", files)

    def test_a720_windows_verification_marker_mandatory(self):
        files = dict(self.files)
        marker = guard.REQUIRED_A720_WORKFLOW_MARKERS[0].encode()
        files[guard.A720_WORKFLOW] = self.a720_workflow.replace(marker, b"REMOVED", 1)
        self.expect("A720_WINDOWS_SCOPE_SAFETY_CHECK_MISSING", files)


    def test_a721_required_workflow_missing_denied(self):
        files = dict(self.files)
        del files[guard.A721_WORKFLOW]
        self.expect("REQUIRED_WORKFLOW_MISSING", files)

    def test_a721_exe_upload_forbidden(self):
        files = dict(self.files)
        files[guard.A721_WORKFLOW] += b"\nuses: actions/upload-artifact@v4\n"
        self.expect("A721_FIXTURE_ARTIFACT_UPLOAD_FOUND", files)

    def test_a721_security_runtime_marker_mandatory(self):
        files = dict(self.files)
        marker = guard.REQUIRED_A721_WORKFLOW_MARKERS[0].encode()
        files[guard.A721_WORKFLOW] = self.a721_workflow.replace(marker, b"REMOVED", 1)
        self.expect("A721_WINDOWS_SCOPE_SAFETY_CHECK_MISSING", files)


    def test_a722_workflow_absence_fails_closed(self):
        files = dict(self.files)
        del files[guard.A722_WORKFLOW]
        self.expect("REQUIRED_WORKFLOW_MISSING", files)

    def test_a722_exe_artifact_upload_denied(self):
        files = dict(self.files)
        files[guard.A722_WORKFLOW] += b"\nuses: actions/upload-artifact@v4\n"
        self.expect("A722_FIXTURE_ARTIFACT_UPLOAD_FOUND", files)

    def test_a722_security_case_runtime_marker_required(self):
        files = dict(self.files)
        marker = guard.REQUIRED_A722_WORKFLOW_MARKERS[0].encode()
        files[guard.A722_WORKFLOW] = self.a722_workflow.replace(marker, b"REMOVED", 1)
        self.expect("A722_WINDOWS_SCOPE_SAFETY_CHECK_MISSING", files)

    def test_a723_missing_workflow_denied(self):
        files = dict(self.files)
        del files[guard.A723_WORKFLOW]
        self.expect("REQUIRED_WORKFLOW_MISSING", files)

    def test_a723_artifact_upload_denied(self):
        files = dict(self.files)
        files[guard.A723_WORKFLOW] += b"\nuses: actions/upload-artifact@v4\n"
        self.expect("A723_FIXTURE_ARTIFACT_UPLOAD_FOUND", files)

    def test_a723_windows_security_verification_marker_required(self):
        files = dict(self.files)
        marker = guard.REQUIRED_A723_WORKFLOW_MARKERS[0].encode()
        files[guard.A723_WORKFLOW] = self.a723_workflow.replace(marker, b"REMOVED", 1)
        self.expect("A723_WINDOWS_SCOPE_SAFETY_CHECK_MISSING", files)

    def test_a724_missing_workflow_rejected(self):
        files = dict(self.files)
        del files[guard.A724_WORKFLOW]
        self.expect("REQUIRED_WORKFLOW_MISSING", files)

    def test_a724_artifact_upload_denied(self):
        files = dict(self.files)
        files[guard.A724_WORKFLOW] += b"\nuses: actions/upload-artifact@v4\n"
        self.expect("A724_FIXTURE_ARTIFACT_UPLOAD_FOUND", files)

    def test_a724_windows_runtime_marker_required(self):
        files = dict(self.files)
        marker = guard.REQUIRED_A724_WORKFLOW_MARKERS[0].encode()
        files[guard.A724_WORKFLOW] = self.a724_workflow.replace(marker, b"REMOVED", 1)
        self.expect("A724_WINDOWS_SCOPE_SAFETY_CHECK_MISSING", files)

    def test_a725_required_workflow_missing_rejected(self):
        files = dict(self.files)
        del files[guard.A725_WORKFLOW]
        self.expect("REQUIRED_WORKFLOW_MISSING", files)

    def test_a725_fixture_artifact_upload_rejected(self):
        files = dict(self.files)
        files[guard.A725_WORKFLOW] += b"\nuses: actions/upload-artifact@v4\n"
        self.expect("A725_FIXTURE_ARTIFACT_UPLOAD_FOUND", files)

    def test_a725_windows_security_runtime_marker_required(self):
        files = dict(self.files)
        marker = guard.REQUIRED_A725_WORKFLOW_MARKERS[0].encode()
        files[guard.A725_WORKFLOW] = self.a725_workflow.replace(marker, b"REMOVED", 1)
        self.expect("A725_WINDOWS_SCOPE_SAFETY_CHECK_MISSING", files)

    def test_a726_required_workflow_missing(self):
        files = dict(self.files)
        del files[guard.A726_WORKFLOW]
        self.expect("REQUIRED_WORKFLOW_MISSING", files)

    def test_a726_artifact_upload_refused(self):
        files = dict(self.files)
        files[guard.A726_WORKFLOW] += b"\nuses: actions/upload-artifact@v4\n"
        self.expect("A726_FIXTURE_ARTIFACT_UPLOAD_FOUND", files)

    def test_a726_runtime_security_assertion_required(self):
        files = dict(self.files)
        marker = guard.REQUIRED_A726_WORKFLOW_MARKERS[0].encode()
        files[guard.A726_WORKFLOW] = self.a726_workflow.replace(marker, b"REMOVED", 1)
        self.expect("A726_WINDOWS_SCOPE_SAFETY_CHECK_MISSING", files)

    def test_a727_missing_workflow_refused(self):
        files = dict(self.files)
        del files[guard.A727_WORKFLOW]
        self.expect("REQUIRED_WORKFLOW_MISSING", files)

    def test_a727_artifact_upload_refused(self):
        files = dict(self.files)
        files[guard.A727_WORKFLOW] += b"\nuses: actions/upload-artifact@v4\n"
        self.expect("A727_FIXTURE_ARTIFACT_UPLOAD_FOUND", files)

    def test_a727_windows_security_marker_required(self):
        files = dict(self.files)
        marker = guard.REQUIRED_A727_WORKFLOW_MARKERS[0].encode()
        files[guard.A727_WORKFLOW] = self.a727_workflow.replace(marker, b"REMOVED", 1)
        self.expect("A727_WINDOWS_SCOPE_SAFETY_CHECK_MISSING", files)

    def test_a728_missing_workflow_rejected(self):
        files = dict(self.files)
        del files[guard.A728_WORKFLOW]
        self.expect("REQUIRED_WORKFLOW_MISSING", files)

    def test_a728_artifact_upload_rejected(self):
        files = dict(self.files)
        files[guard.A728_WORKFLOW] += b"\nuses: actions/upload-artifact@v4\n"
        self.expect("A728_FIXTURE_ARTIFACT_UPLOAD_FOUND", files)

    def test_a728_runtime_marker_required(self):
        files = dict(self.files)
        marker = guard.REQUIRED_A728_WORKFLOW_MARKERS[0].encode()
        files[guard.A728_WORKFLOW] = self.a728_workflow.replace(marker, b"REMOVED", 1)
        self.expect("A728_WINDOWS_SCOPE_SAFETY_CHECK_MISSING", files)

    def test_a729_new_workflow_required(self):
        files=dict(self.files)
        del files[guard.A729_WORKFLOW]
        self.expect("REQUIRED_WORKFLOW_MISSING",files)

    def test_a729_artifact_upload_denied(self):
        files=dict(self.files)
        files[guard.A729_WORKFLOW]+=b"\nuses: actions/upload-artifact@v4\n"
        self.expect("A729_FIXTURE_ARTIFACT_UPLOAD_FOUND",files)

    def test_a729_windows_scope_marker_required(self):
        files=dict(self.files)
        marker=guard.REQUIRED_A729_WORKFLOW_MARKERS[0].encode()
        files[guard.A729_WORKFLOW]=self.a729_workflow.replace(marker,b"REMOVED",1)
        self.expect("A729_WINDOWS_SCOPE_SAFETY_CHECK_MISSING",files)

    def test_a730_missing_workflow_denied(self):
        files=dict(self.files)
        del files[guard.A730_WORKFLOW]
        self.expect("REQUIRED_WORKFLOW_MISSING",files)

    def test_a730_artifact_upload_denied(self):
        files=dict(self.files)
        files[guard.A730_WORKFLOW]+=b"\nuses: actions/upload-artifact@v4\n"
        self.expect("A730_FIXTURE_ARTIFACT_UPLOAD_FOUND",files)

    def test_a730_windows_scope_marker_required(self):
        files=dict(self.files)
        marker=guard.REQUIRED_A730_WORKFLOW_MARKERS[0].encode()
        files[guard.A730_WORKFLOW]=self.a730_workflow.replace(marker,b"REMOVED",1)
        self.expect("A730_WINDOWS_SCOPE_SAFETY_CHECK_MISSING",files)

    def test_a731_missing_workflow_rejected(self):
        files=dict(self.files)
        del files[guard.A731_WORKFLOW]
        self.expect("REQUIRED_WORKFLOW_MISSING", files)

    def test_a731_artifact_upload_rejected(self):
        files=dict(self.files)
        files[guard.A731_WORKFLOW]+=b"\nuses: actions/upload-artifact@v4\n"
        self.expect("A731_FIXTURE_ARTIFACT_UPLOAD_FOUND", files)

    def test_a731_windows_safety_marker_mandatory(self):
        files=dict(self.files)
        marker=guard.REQUIRED_A731_WORKFLOW_MARKERS[0].encode()
        files[guard.A731_WORKFLOW]=self.a731_workflow.replace(marker,b"REMOVED",1)
        self.expect("A731_WINDOWS_SCOPE_SAFETY_CHECK_MISSING", files)

    def test_a732_required_workflow_missing(self):
        files=dict(self.files)
        del files[guard.A732_WORKFLOW]
        self.expect("REQUIRED_WORKFLOW_MISSING",files)

    def test_a732_artifact_upload_refused(self):
        files=dict(self.files)
        files[guard.A732_WORKFLOW]+=b"\nuses: actions/upload-artifact@v4\n"
        self.expect("A732_ARTIFACT_UPLOAD_REFUSED",files)

    def test_a732_approval_gate_marker_required(self):
        files=dict(self.files)
        marker=guard.REQUIRED_A732_WORKFLOW_MARKERS[0].encode()
        files[guard.A732_WORKFLOW]=self.a732_workflow.replace(marker,b"REMOVED",1)
        self.expect("A732_MANUAL_REVIEW_GUARD_MISSING",files)

    def test_a733_workflow_required(self):
        files=dict(self.files)
        del files[guard.A733_WORKFLOW]
        self.expect("REQUIRED_WORKFLOW_MISSING",files)

    def test_a733_upload_denied(self):
        files=dict(self.files)
        files[guard.A733_WORKFLOW]+=b"\nuses: actions/upload-artifact@v4\n"
        self.expect("A733_VM_SCRIPT_ARTIFACT_UPLOAD_FOUND",files)

    def test_a733_static_parser_marker_required(self):
        files=dict(self.files)
        marker=guard.REQUIRED_A733_WORKFLOW_MARKERS[2].encode()
        files[guard.A733_WORKFLOW]=self.a733_workflow.replace(marker,b"REMOVED",1)
        self.expect("A733_STATIC_ONLY_SAFETY_CHECK_MISSING",files)

    def test_good_synthetic_repository_passes(self):
        self.assertEqual(self.audit(), ())

    def test_pinned_source_changed_is_detected(self):
        files = dict(self.files)
        files[guard.FIX5] += b"\n// unreviewed mutation"
        self.expect("PINNED_SOURCE_HASH_CHANGED", files)

    def test_missing_fix5_source_fails(self):
        files = dict(self.files)
        del files[guard.FIX5]
        self.expect("PINNED_SOURCE_MISSING", files)

    def test_missing_fix6_source_fails(self):
        files = dict(self.files)
        del files[guard.FIX6]
        self.expect("PINNED_SOURCE_MISSING", files)

    def test_lab_precondition_marker_missing_fails(self):
        files = dict(self.files)
        files[guard.FIX5] = files[guard.FIX5].replace(b"RequireNoLiveNetworkAdapters", b"REMOVED")
        self.expect("LAB_ISOLATION_GUARD_MISSING", files)

    def test_fix6_strict_readback_missing_fails(self):
        files = dict(self.files)
        files[guard.FIX6] = files[guard.FIX6].replace(b"StrictConditionsEqual", b"REMOVED")
        self.expect("FIX6_STRICT_READBACK_MARKER_MISSING", files)

    def test_missing_fix7_source_fails(self):
        files = dict(self.files)
        del files[guard.FIX7]
        self.expect("PINNED_SOURCE_MISSING", files)

    def test_fix7_source_changed_after_pin_is_detected(self):
        files = dict(self.files)
        files[guard.FIX7] += b"\n// unreviewed experiment writer change"
        self.expect("PINNED_SOURCE_HASH_CHANGED", files)

    def test_fix7_both_sides_duplicate_guard_required(self):
        files = dict(self.files)
        files[guard.FIX7] = files[guard.FIX7].replace(
            b"IsEqualGUID(expected[i].fieldKey, expected[j].fieldKey)", b"OMITTED"
        )
        self.expect("FIX7_UNIQUE_FIELD_GUARD_MISSING", files)

    def test_fix7_missing_lab_isolation_marker_is_denied(self):
        files = dict(self.files)
        files[guard.FIX7] = files[guard.FIX7].replace(
            b"RequireNoLiveNetworkAdapters", b"REMOVED"
        )
        self.expect("LAB_ISOLATION_GUARD_MISSING", files)

    def test_fix7_workflow_missing_is_denied(self):
        files = dict(self.files)
        del files[guard.FIX7_WORKFLOW]
        self.expect("REQUIRED_WORKFLOW_MISSING", files)

    def test_fix7_executable_artifact_upload_is_denied(self):
        files = dict(self.files)
        files[guard.FIX7_WORKFLOW] += b"    uses: actions/upload-artifact@v4\n"
        self.expect("FIX7_EXE_ARTIFACT_UPLOAD_FOUND", files)

    def test_fix7_compile_only_safety_check_removed_is_denied(self):
        files = dict(self.files)
        files[guard.FIX7_WORKFLOW] = files[guard.FIX7_WORKFLOW].replace(
            b"A79_GATED_EXE_NOT_RUN_AND_NOT_UPLOADED", b"OMITTED"
        )
        self.expect("FIX7_COMPILE_ONLY_SAFETY_CHECK_MISSING", files)

    def test_missing_fix8_source_is_denied(self):
        files = dict(self.files)
        del files[guard.FIX8]
        self.expect("PINNED_SOURCE_MISSING", files)

    def test_fix8_unreviewed_source_mutation_detected(self):
        files = dict(self.files)
        files[guard.FIX8] += b"\n// unreviewed mutation"
        self.expect("PINNED_SOURCE_HASH_CHANGED", files)

    def test_fix8_missing_bounded_probe_marker_is_denied(self):
        files = dict(self.files)
        files[guard.FIX8] = files[guard.FIX8].replace(
            b"PeekNamedPipe(reader.handle", b"REMOVED"
        )
        self.expect("FIX8_BOUNDED_PROBE_GUARD_MISSING", files)

    def test_fix8_missing_dynamic_session_marker_is_denied(self):
        files = dict(self.files)
        files[guard.FIX8] = files[guard.FIX8].replace(
            b"FWPM_SESSION_FLAG_DYNAMIC", b"REMOVED"
        )
        self.expect("LAB_ISOLATION_GUARD_MISSING", files)

    def test_fix8_missing_required_workflow_denied(self):
        files = dict(self.files)
        del files[guard.FIX8_WORKFLOW]
        self.expect("REQUIRED_WORKFLOW_MISSING", files)

    def test_fix8_binary_artifact_upload_denied(self):
        files = dict(self.files)
        files[guard.FIX8_WORKFLOW] += b"    uses: actions/upload-artifact@v4\n"
        self.expect("FIX8_EXE_ARTIFACT_UPLOAD_FOUND", files)

    def test_fix8_windows_import_safety_gate_removed_denied(self):
        files = dict(self.files)
        files[guard.FIX8_WORKFLOW] = files[guard.FIX8_WORKFLOW].replace(
            b"A710_READONLY_PE_NO_WFP_WRITE_IMPORTS", b"REMOVED"
        )
        self.expect("FIX8_COMPILE_ONLY_SAFETY_CHECK_MISSING", files)

    def test_missing_fix9_source_is_denied(self):
        files = dict(self.files)
        del files[guard.FIX9]
        self.expect("PINNED_SOURCE_MISSING", files)

    def test_fix9_hash_changed_is_denied(self):
        files = dict(self.files)
        files[guard.FIX9] += b"\n// unreviewed change"
        self.expect("PINNED_SOURCE_HASH_CHANGED", files)

    def test_fix9_job_scope_marker_missing_is_denied(self):
        files = dict(self.files)
        files[guard.FIX9] = files[guard.FIX9].replace(
            b"AssignProcessToJobObject(scopedJob.handle, child.handle)",
            b"UNSAFE_REPLACEMENT",
        )
        self.expect("FIX9_SCOPED_JOB_GUARD_MISSING", files)

    def test_fix9_missing_lab_barrier_is_denied(self):
        files = dict(self.files)
        files[guard.FIX9] = files[guard.FIX9].replace(
            b"RequireNoLiveNetworkAdapters", b"REMOVED",
        )
        self.expect("LAB_ISOLATION_GUARD_MISSING", files)

    def test_fix9_workflow_absent_is_denied(self):
        files = dict(self.files)
        del files[guard.FIX9_WORKFLOW]
        self.expect("REQUIRED_WORKFLOW_MISSING", files)

    def test_fix9_executable_artifact_upload_is_denied(self):
        files = dict(self.files)
        files[guard.FIX9_WORKFLOW] += b"    uses: actions/upload-artifact@v4\n"
        self.expect("FIX9_EXE_ARTIFACT_UPLOAD_FOUND", files)

    def test_fix9_compile_only_safety_assertion_missing_is_denied(self):
        files = dict(self.files)
        files[guard.FIX9_WORKFLOW] = files[guard.FIX9_WORKFLOW].replace(
            b"A714_NO_FIX9_BINARY_UPLOADED_OR_RUN", b"MISSING",
        )
        self.expect("FIX9_COMPILE_ONLY_SAFETY_CHECK_MISSING", files)

    def test_missing_fix10_source_is_denied(self):
        files = dict(self.files)
        del files[guard.FIX10]
        self.assertIn(guard.Finding("PINNED_SOURCE_MISSING", guard.FIX10),
                      self.audit(files))

    def test_fix10_hash_changed_is_denied(self):
        files = dict(self.files)
        files[guard.FIX10] += b"\n// unreviewed cleanup change"
        self.assertIn(guard.Finding("PINNED_SOURCE_HASH_CHANGED", guard.FIX10),
                      self.audit(files))

    def test_fix10_cleanup_and_inherited_markers_are_required(self):
        # Each FIX9 barrier remains mandatory in the separate FIX10 source.
        for marker in guard.REQUIRED_FIX10_EXTRA:
            with self.subTest(marker=marker):
                files = dict(self.files)
                files[guard.FIX10] = files[guard.FIX10].replace(marker.encode(), b"REMOVED")
                self.assertIn(guard.Finding("FIX10_EXPLICIT_CLEANUP_GUARD_MISSING", guard.FIX10),
                              self.audit(files))

    def test_fix10_original_lab_isolation_barriers_are_required(self):
        for marker in guard.REQUIRED_LAB_BARRIERS:
            with self.subTest(marker=marker):
                files = dict(self.files)
                files[guard.FIX10] = files[guard.FIX10].replace(marker.encode(), b"REMOVED")
                self.assertIn(guard.Finding("LAB_ISOLATION_GUARD_MISSING", guard.FIX10),
                              self.audit(files))

    def test_fix10_combined_workflow_absent_is_denied(self):
        files = dict(self.files)
        del files[guard.FIX10_WORKFLOW]
        self.assertIn(guard.Finding("REQUIRED_WORKFLOW_MISSING", guard.FIX10_WORKFLOW),
                      self.audit(files))

    def test_fix10_combined_workflow_artifact_upload_is_denied(self):
        files = dict(self.files)
        files[guard.FIX10_WORKFLOW] += b"    uses: actions/upload-artifact@v4\n"
        self.assertIn(guard.Finding("FIX10_EXE_ARTIFACT_UPLOAD_FOUND", guard.FIX10_WORKFLOW),
                      self.audit(files))

    def test_fix10_compile_and_fixture_import_checks_are_required(self):
        for marker in guard.REQUIRED_FIX10_WORKFLOW_MARKERS:
            with self.subTest(marker=marker):
                files = dict(self.files)
                files[guard.FIX10_WORKFLOW] = files[guard.FIX10_WORKFLOW].replace(
                    marker.encode(), b"REMOVED",
                )
                self.assertIn(guard.Finding("FIX10_COMPILE_ONLY_SAFETY_CHECK_MISSING",
                                          guard.FIX10_WORKFLOW), self.audit(files))

    def test_missing_workflow_is_detected(self):
        files = dict(self.files)
        del files[guard.REQUIRED_WORKFLOWS[0]]
        self.expect("REQUIRED_WORKFLOW_MISSING", files)

    def test_push_trigger_is_denied(self):
        files = dict(self.files)
        files[guard.REQUIRED_WORKFLOWS[0]] = self.workflow.replace(
            b"  workflow_dispatch:\n", b"  workflow_dispatch:\n  push:\n"
        )
        self.expect("UNEXPECTED_AUTOMATIC_TRIGGER", files)

    def test_inline_push_branch_mapping_is_denied(self):
        files = dict(self.files)
        files[guard.REQUIRED_WORKFLOWS[0]] = self.workflow.replace(
            b"  workflow_dispatch:\n",
            b"  workflow_dispatch:\n  push: {branches: [main]}\n"
        )
        self.expect("UNEXPECTED_AUTOMATIC_TRIGGER", files)

    def test_inline_schedule_cron_is_denied(self):
        files = dict(self.files)
        files[guard.REQUIRED_WORKFLOWS[0]] = self.workflow.replace(
            b"  workflow_dispatch:\n",
            b"  workflow_dispatch:\n  schedule: [{cron: '0 0 * * *'}]\n"
        )
        self.expect("UNEXPECTED_AUTOMATIC_TRIGGER", files)

    def test_inline_pull_request_target_is_denied(self):
        files = dict(self.files)
        files[guard.REQUIRED_WORKFLOWS[0]] = self.workflow.replace(
            b"  workflow_dispatch:\n",
            b"  workflow_dispatch:\n  pull_request_target: {types: [opened]}\n"
        )
        self.expect("UNEXPECTED_AUTOMATIC_TRIGGER", files)

    def test_schedule_trigger_is_denied(self):
        files = dict(self.files)
        files[guard.REQUIRED_WORKFLOWS[0]] = self.workflow.replace(
            b"  workflow_dispatch:\n", b"  workflow_dispatch:\n  schedule:\n"
        )
        self.expect("UNEXPECTED_AUTOMATIC_TRIGGER", files)

    def test_pull_request_trigger_is_denied(self):
        files = dict(self.files)
        files[guard.REQUIRED_WORKFLOWS[0]] = self.workflow.replace(
            b"  workflow_dispatch:\n", b"  pull_request:\n"
        )
        self.expect("UNEXPECTED_AUTOMATIC_TRIGGER", files)

    def test_read_only_permissions_missing_is_denied(self):
        files = dict(self.files)
        files[guard.REQUIRED_WORKFLOWS[0]] = self.workflow.replace(
            b"contents: read", b"contents: write"
        )
        self.expect("MISSING_READONLY_CONTENTS_PERMISSION", files)

    def test_no_manual_workflow_dispatch_is_denied(self):
        files = dict(self.files)
        files[guard.REQUIRED_WORKFLOWS[0]] = self.workflow.replace(
            b"  workflow_dispatch:\n", b""
        )
        self.expect("WORKFLOW_NOT_MANUAL_DISPATCH", files)

    def test_quoted_on_trigger_is_accepted(self):
        files = dict(self.files)
        files[guard.REQUIRED_WORKFLOWS[0]] = self.workflow.replace(
            b"on:\n", b"'on':\n"
        )
        self.assertEqual(self.audit(files), ())

    def test_double_quoted_on_trigger_is_accepted(self):
        files = dict(self.files)
        files[guard.REQUIRED_WORKFLOWS[0]] = self.workflow.replace(
            b"on:\n", b'"on":\n'
        )
        self.assertEqual(self.audit(files), ())

    def test_embedded_lab_apply_cli_run_is_denied(self):
        files = dict(self.files)
        files[guard.REQUIRED_WORKFLOWS[0]] += (
            b"  run: .\\CNG-WfpLab-EXE.exe --lab-apply\n"
        )
        self.expect("LAB_EXE_INVOCATION_FOUND", files)

    def test_legacy_safety_warning_bullet_is_not_executable(self):
        files = dict(self.files)
        files[".github/workflows/old-build-notice.yml"] = self.workflow + (
            b"      - explicit --lab-apply argument\n"
        )
        self.assertEqual(self.audit(files), ())

    def test_non_comment_lab_apply_in_ci_still_fails(self):
        files = dict(self.files)
        files[guard.REQUIRED_WORKFLOWS[0]] += (
            b"  run: echo ./CNG-WfpLab.exe --lab-apply\n"
        )
        self.expect("LAB_EXE_INVOCATION_FOUND", files)

    def test_fix6_artifact_upload_is_denied(self):
        files = dict(self.files)
        files[guard.FIX6_WORKFLOW] += b"    uses: actions/upload-artifact@v4\n"
        self.expect("FIX6_EXE_ARTIFACT_UPLOAD_FOUND", files)

    def test_fix6_pe_import_assertion_missing_is_denied(self):
        files = dict(self.files)
        files[guard.FIX6_WORKFLOW] = files[guard.FIX6_WORKFLOW].replace(
            b"FIX6_READONLY_EXE_NO_WFP_WRITER_IMPORTS_PASSED", b"OMITTED"
        )
        self.expect("FIX6_PE_IMPORT_SAFETY_CHECK_MISSING", files)

    def test_self_workflow_checked_including_inline_push(self):
        files = dict(self.files)
        files[guard.A73_SELF_WORKFLOW] = self.workflow.replace(
            b"  workflow_dispatch:\n",
            b"  workflow_dispatch:\n  push: [main]\n"
        )
        self.expect("UNEXPECTED_AUTOMATIC_TRIGGER", files)

    def test_self_workflow_when_manual_only_is_accepted(self):
        files = dict(self.files)
        files[guard.A73_SELF_WORKFLOW] = self.workflow
        self.assertEqual(self.audit(files), ())

    def test_inline_push_list_is_rejected(self):
        files = dict(self.files)
        files[guard.REQUIRED_WORKFLOWS[0]] = self.workflow.replace(
            b"  workflow_dispatch:\n",
            b"  workflow_dispatch:\n  push: [main]\n"
        )
        self.expect("UNEXPECTED_AUTOMATIC_TRIGGER", files)

    def test_inline_push_mapping_is_rejected(self):
        files = dict(self.files)
        files[guard.REQUIRED_WORKFLOWS[0]] = self.workflow.replace(
            b"  workflow_dispatch:\n",
            b"  workflow_dispatch:\n  push: {branches: [main]}\n"
        )
        self.expect("UNEXPECTED_AUTOMATIC_TRIGGER", files)

    def test_unknown_automatic_trigger_is_denied(self):
        files = dict(self.files)
        files[guard.REQUIRED_WORKFLOWS[0]] = self.workflow.replace(
            b"  workflow_dispatch:\n",
            b"  workflow_dispatch:\n  deployment_status:\n"
        )
        self.expect("UNEXPECTED_AUTOMATIC_TRIGGER", files)

    def test_scalar_on_shorthand_is_not_accepted(self):
        files = dict(self.files)
        files[guard.REQUIRED_WORKFLOWS[0]] = self.workflow.replace(
            b"on:\n  workflow_dispatch:\n",
            b"on: [workflow_dispatch, push]\n"
        )
        self.expect("WORKFLOW_NOT_MANUAL_DISPATCH", files)

    def test_duplicate_on_sections_fail_closed(self):
        files = dict(self.files)
        files[guard.REQUIRED_WORKFLOWS[0]] += (
            b"on:\n  workflow_dispatch:\n"
        )
        self.expect("WORKFLOW_NOT_MANUAL_DISPATCH", files)

    def test_nested_job_write_permission_is_denied(self):
        files = dict(self.files)
        files[guard.REQUIRED_WORKFLOWS[0]] += (
            b"    permissions:\n      contents: write\n"
        )
        self.expect("ELEVATED_GITHUB_PERMISSION_FOUND", files)

    def test_write_all_permission_is_denied(self):
        files = dict(self.files)
        files[guard.REQUIRED_WORKFLOWS[0]] += (
            b"    permissions: write-all\n"
        )
        self.expect("ELEVATED_GITHUB_PERMISSION_FOUND", files)

    def test_comment_with_push_keyword_is_not_a_trigger(self):
        files = dict(self.files)
        files[guard.REQUIRED_WORKFLOWS[0]] += (
            b"# push: [main] is forbidden; this is a comment\n"
        )
        self.assertEqual(self.audit(files), ())

    def test_an_other_workflow_cannot_bypass_manual_only_gate(self):
        files = dict(self.files)
        files[".github/workflows/unexpected.yml"] = (
            b"name: unexpected\non:\n  push:\npermissions:\n  contents: read\n"
        )
        self.expect("UNEXPECTED_AUTOMATIC_TRIGGER", files)


if __name__ == "__main__":
    unittest.main()

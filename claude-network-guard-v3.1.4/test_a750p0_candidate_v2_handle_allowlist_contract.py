"""Static-only contract for the V2 pinned-probe handle inheritance boundary.

This file never compiles or runs the WFP writer, starts a process, opens WFP,
touches a VM, or performs network I/O. A.7.30 supplies separate WFP-free
Windows evidence for the underlying PROC_THREAD_ATTRIBUTE_HANDLE_LIST API.
"""
import hashlib
import json
from pathlib import Path
import re
import unittest

HERE = Path(__file__).resolve().parent
V1 = HERE / "wfp_lab" / "CNG-WfpLab-A750P0-CorrectedCandidate-NotReady.cpp"
V2 = HERE / "wfp_lab" / "CNG-WfpLab-A750P0-CorrectedCandidate-NotReady-V2.cpp"
APPROVAL = HERE / "a732_wfp_guest_approval_manifest.json"
PLAN = HERE / "a750p0_source_only_30_case_plan.json"

V1_SHA256 = "375F6EFFF5352F1C0DC7F1307221E29A673B3184C9A955D20C896F0C30888288"
V2_SHA256 = "C252B6726A15A3485F1EEA56CC2985A3ADE2B629760AC296FE88B87D7C41942C"
V2_BYTES = 57358


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest().upper()


class A750P0V2HandleAllowlistContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v1 = V1.read_text(encoding="utf-8")
        cls.v2 = V2.read_text(encoding="utf-8")
        cls.approval = json.loads(APPROVAL.read_text(encoding="utf-8"))
        cls.plan = json.loads(PLAN.read_text(encoding="utf-8"))

    def test_v1_is_unchanged_and_its_inheritance_gap_is_preserved_as_history(self):
        self.assertEqual(sha256(V1), V1_SHA256)
        self.assertIn("CreateProcessW(path.c_str(), commandLine.data()", self.v1)
        self.assertIn("TRUE, CREATE_SUSPENDED | CREATE_NO_WINDOW", self.v1)
        self.assertNotIn("PROC_THREAD_ATTRIBUTE_HANDLE_LIST", self.v1)

    def test_v2_source_identity_is_pinned(self):
        self.assertEqual(sha256(V2), V2_SHA256)
        self.assertEqual(V2.stat().st_size, V2_BYTES)

    def test_v2_uses_extended_startup_info_and_explicit_handle_list(self):
        self.assertIn("STARTUPINFOEXW startup{}", self.v2)
        self.assertIn("startup.StartupInfo.cb = sizeof(startup)", self.v2)
        self.assertIn("startup.lpAttributeList = attributeList", self.v2)
        self.assertIn("InitializeProcThreadAttributeList(nullptr, 1, 0, &attributeBytes)", self.v2)
        self.assertIn("InitializeProcThreadAttributeList(attributeList, 1, 0, &attributeBytes)", self.v2)
        self.assertIn("UpdateProcThreadAttribute(attributeList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST", self.v2)
        self.assertIn("DeleteProcThreadAttributeList(value)", self.v2)

    def test_exact_inherited_handle_set_is_stdin_and_shared_stdout_stderr_only(self):
        match = re.search(r"HANDLE inheritedHandles\[\]\s*=\s*\{([^}]*)\}", self.v2)
        self.assertIsNotNone(match)
        handles = [part.strip() for part in match.group(1).split(",")]
        self.assertEqual(handles, ["nullInput.handle", "writer.handle"])
        self.assertNotIn("reader.handle", handles)
        self.assertIn("startup.StartupInfo.hStdInput = nullInput.handle", self.v2)
        self.assertIn("startup.StartupInfo.hStdOutput = writer.handle", self.v2)
        self.assertIn("startup.StartupInfo.hStdError = writer.handle", self.v2)

    def test_inheritance_flags_are_read_back_for_all_three_pipe_handles(self):
        self.assertIn("GetHandleInformation(reader.handle, &readerFlags)", self.v2)
        self.assertIn("(readerFlags & HANDLE_FLAG_INHERIT) != 0", self.v2)
        self.assertIn("GetHandleInformation(writer.handle, &writerFlags)", self.v2)
        self.assertIn("(writerFlags & HANDLE_FLAG_INHERIT) == 0", self.v2)
        self.assertIn("GetHandleInformation(nullInput.handle, &inputFlags)", self.v2)
        self.assertIn("(inputFlags & HANDLE_FLAG_INHERIT) == 0", self.v2)
        self.assertIn("SetHandleInformation(reader.handle, HANDLE_FLAG_INHERIT, 0)", self.v2)

    def test_createprocess_requires_extended_startup_flag_and_allowlist(self):
        match = re.search(r"CreateProcessW\(path\.c_str\(\), commandLine\.data\(\),(.*?)\)", self.v2, re.S)
        self.assertIsNotNone(match)
        call = match.group(1)
        self.assertIn("TRUE", call)
        self.assertIn("EXTENDED_STARTUPINFO_PRESENT", call)
        self.assertIn("CREATE_SUSPENDED", call)
        self.assertIn("&startup.StartupInfo", call)

    def test_attribute_list_sizing_failure_is_fail_closed(self):
        self.assertIn("GetLastError() != ERROR_INSUFFICIENT_BUFFER", self.v2)
        self.assertIn("attributeBytes == 0", self.v2)
        self.assertIn("throw std::runtime_error", self.v2)
        self.assertIn("UpdateProcThreadAttribute HANDLE_LIST", self.v2)

    def test_v2_does_not_remove_writer_compile_barrier(self):
        self.assertIn("#if defined(CNG_ENABLE_LAB_APPLY)", self.v2)
        self.assertIn("#error CNG_A750P0_WRITER_NOT_READY", self.v2)
        self.assertIn("CNG_ENABLE_LAB_APPLY", self.v2)
        self.assertIn("three-phase target/non-target/recovered matrix", self.v2)
        self.assertIn("independent hard-deadline supervisor", self.v2)

    def test_approval_and_thirty_case_plan_remain_unexecuted(self):
        auth = self.approval["authorization"]
        self.assertEqual(auth["state"], "NOT_GRANTED")
        self.assertIs(auth["explicit_case_by_case_permission"], False)
        self.assertIs(auth["automatic_execution_allowed"], False)
        self.assertEqual(self.plan["authorization_state"], "NOT_GRANTED")
        self.assertEqual(self.plan["execution_state"], "NOT_RUN")
        self.assertEqual(len(self.plan["planned_invocations"]), 30)
        self.assertTrue(all(row["run_state"] == "NOT_RUN" for row in self.plan["planned_invocations"]))


    def test_pipe_and_attribute_list_setup_order_is_fail_closed(self):
        start = self.v2.index("ProbeResult RunPinnedProbe(")
        end = self.v2.index("\\nvoid PrintProbeOutput", start)
        block = self.v2[start:end]
        ordered = (
            "CreatePipe(&readHandle, &writeHandle, &security, 0)",
            "SetHandleInformation(reader.handle, HANDLE_FLAG_INHERIT, 0)",
            "GetHandleInformation(reader.handle, &readerFlags)",
            "HANDLE inheritedHandles[] = {nullInput.handle, writer.handle};",
            "InitializeProcThreadAttributeList(nullptr, 1, 0, &attributeBytes)",
            "std::vector<std::max_align_t> attributeStorage",
            "InitializeProcThreadAttributeList(attributeList, 1, 0, &attributeBytes)",
            "AttributeListCleanup attributeListCleanup{attributeList}",
            "UpdateProcThreadAttribute(attributeList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST",
            "startup.lpAttributeList = attributeList",
            "CreateProcessW(path.c_str(), commandLine.data()",
        )
        positions = [block.index(token) for token in ordered]
        self.assertEqual(positions, sorted(positions))

    def test_exact_child_is_job_assigned_before_resume_and_parent_closes_writer_afterward(self):
        start = self.v2.index("ProbeResult RunPinnedProbe(")
        end = self.v2.index("\\nvoid PrintProbeOutput", start)
        block = self.v2[start:end]
        assign = block.index("AssignProcessToJobObject(scopedJob.handle, child.handle)")
        resume = block.index("ResumeThread(thread.handle)")
        close_parent_writer = block.index("writer.reset()")
        self.assertLess(assign, resume)
        self.assertLess(resume, close_parent_writer)

    def test_v2_handle_allowlist_code_is_inside_the_compile_blocked_writer_branch(self):
        branch = self.v2.index("namespace {\\n#if defined(CNG_ENABLE_LAB_APPLY)")
        probe = self.v2.index("ProbeResult RunPinnedProbe(")
        close = self.v2.index("#endif // CNG_ENABLE_LAB_APPLY")
        self.assertLess(branch, probe)
        self.assertLess(probe, close)
        self.assertIn("#error CNG_A750P0_WRITER_NOT_READY", self.v2)


if __name__ == "__main__":
    unittest.main()

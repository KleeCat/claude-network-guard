"""Fabricated binaries and owned temporary files only; no native build or run."""
import contextlib
import io
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

import a750p0_committed_supervisor_death_compile_review as review
from test_a750p0_diagnostic_coff_review import coff
from test_a750p0_diagnostic_v4_compile_review import fabricated_pe
from test_a750p0_diagnostic_v4_stack_review import fixture as stack_fixture, pe
from test_a750p0_v3_link_review import fabricated_exports


NAMES = {
    "main": "wmain", "worker": "?SupervisorDeathWorker@Fake@@",
    "observe": "?ObserveSupervisorDeath@Fake@@", "fault_hook": "??RSupervisorDeathFaultHook@Fake@@",
    "fault_run": "??$RunFault@USupervisorDeathPayload@Fake@@USupervisorDeathFaultHook@Fake@@@windows@committed_supervisor_death_v1@p0@cng@@",
    "reader_run": "??$RunObserved@USupervisorDeathPayload@Fake@@USupervisorDeathObserverHook@Fake@@@windows@committed_worker_exit_v1@p0@cng@@",
    "sentinel_spawn": "?SpawnSentinel@Sentinel@windows@committed_supervisor_death_v1@p0@cng@@Fake@@",
    "sentinel_dispatch": "?DispatchSentinel@windows@committed_supervisor_death_v1@p0@cng@@Fake@@",
    "verify_image": "?VerifyImage@native@p0@cng@@Fake@@",
    "own_image": "?OwnExe@native@p0@cng@@Fake@@",
}
EDGES = {
    "main": ("worker", "observe", "fault_run", "sentinel_spawn", "sentinel_dispatch"),
    "fault_run": ("fault_hook", "verify_image"), "fault_hook": ("observe",),
    "observe": ("reader_run",), "reader_run": ("worker", "verify_image"),
    "verify_image": ("own_image",),
    "sentinel_spawn": ("verify_image",), "sentinel_dispatch": ("own_image",),
}


def committed_object(*, frames=None, edges=None, names=None):
    return stack_fixture(frames=frames, edges=EDGES if edges is None else edges,
                         names=NAMES if names is None else names)[0]


def fixture_object(frames=None):
    return stack_fixture(frames=frames, edges={}, names={"main": "main"})[0]


def writer_imports(target, *, missing=(), extra=(), wrong_origin=None):
    by_dll = {}
    for name in sorted((review.REQUIRED_WRITER_IMPORTS - set(missing)) | set(extra)):
        origin = sorted(review.import_origin(name))[0]
        if wrong_origin and wrong_origin[0] == name:
            origin = wrong_origin[1]
        by_dll.setdefault(origin, []).append(name)
    output = f"Dump of file {target}\n\n  Section contains the following imports:\n"
    for dll, symbols in sorted(by_dll.items()):
        output += "\n    " + dll + "\n"
        output += "".join(f"        {i:X} {name}\n" for i, name in enumerate(symbols))
    return output


def pure_imports(target, extra=(), dll="KERNEL32.dll"):
    return (f"Dump of file {target}\n\n  Section contains the following imports:\n\n    {dll}\n"
            + "".join(f"        {i:X} {name}\n" for i, name in enumerate(("GetStdHandle", "WriteFile", *extra))))


class CommittedSupervisorDeathCompileReviewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inputs = review.verify_inputs()

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="cng-committed-supervisor-death-static-tests-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.destination = self.root / review.STAGING_NAME
        self.owner = {"GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "1", "GITHUB_JOB": review.JOB_NAME}

    def stage(self):
        return review.stage_copy(self.destination, self.inputs, self.owner)

    def outputs(self):
        for executable, kind in review.EXECUTABLES.items():
            object_name, _, imports_name = review.output_names(executable)
            raw = committed_object() if kind == "writer" else fixture_object() if kind == "fixture" else coff()
            (self.destination / object_name).write_bytes(raw)
            (self.destination / executable).write_bytes(fabricated_pe())
            imports = writer_imports(self.destination / executable) if kind == "writer" else pure_imports(self.destination / executable)
            (self.destination / imports_name).write_text(imports, encoding="utf-8")
        (self.destination / review.WINSOCK_EXPORTS).write_text(fabricated_exports(), encoding="utf-8")

    def verify_outputs(self):
        with contextlib.redirect_stdout(io.StringIO()) as output:
            review.verify_copy(self.destination, self.inputs, self.owner, require_outputs=True)
        return output.getvalue()

    def test_exact_nineteen_file_pins_include_unchanged_thirteen_file_legacy_closure(self):
        self.assertEqual(len(self.inputs), 19)
        self.assertEqual(len(review.v4.SOURCE_MANIFEST), 13)
        self.assertEqual(review.manifest(self.inputs), review.SOURCE_MANIFEST)
        for name, identity in review.v4.SOURCE_MANIFEST.items():
            self.assertEqual(review.SOURCE_MANIFEST[name], identity)
        self.assertEqual(set(review.SOURCE_MANIFEST), review.SOURCE_FILES)
        self.assertFalse((review.ROOT / review.BINDINGS).exists())

    def test_supervisor_death_closure_and_single_portable_fixture_are_exact(self):
        self.assertEqual(review.FIXTURES, {
            "committed-supervisor-death-fixture.exe": "a750p0_committed_supervisor_death_v1_test.cpp"})
        added = review.SOURCE_FILES - set(review.v4.SOURCE_MANIFEST)
        self.assertEqual(added, {
            review.CANDIDATE, "a750p0_committed_worker_exit_v1.hpp",
            "a750p0_committed_worker_exit_v1_windows.hpp", "a750p0_committed_supervisor_death_v1.hpp",
            "a750p0_committed_supervisor_death_v1_windows.hpp",
            "a750p0_committed_supervisor_death_v1_test.cpp"})
        self.assertEqual(len(review.SOURCE_FILES - set(review.FIXTURES.values())), 18)
        self.assertFalse(any("deadline" in name.casefold() for name in review.SOURCE_FILES))
        self.assertEqual(set(review.EXECUTABLES), {
            "committed-supervisor-death-readonly.exe", "CNG-WfpLab-A750P0-Committed-Supervisor-Death-V1.exe",
            "committed-supervisor-death-fixture.exe"})
        self.assertEqual(review.JOB_NAME, "windows-committed-supervisor-death-v1-compile-review")
        self.assertEqual(review.STAGING_NAME, "cng-a750p0-committed-supervisor-death-v1-compile-review")
        self.assertEqual(review.WINSOCK_EXPORTS, "committed-supervisor-death-winsock-exports.txt")

    def test_pinned_actual_sources_use_parent_held_kill97_and_private_sentinel_role(self):
        core = self.inputs["a750p0_committed_supervisor_death_v1.hpp"]
        entry = self.inputs[review.CANDIDATE]
        adapter = self.inputs["a750p0_committed_supervisor_death_v1_windows.hpp"]
        self.assertIn(b"kSupervisorKillExit = 97;", core)
        self.assertEqual(entry.count(b"TerminateProcess(supervisor,death::kSupervisorKillExit)"), 1)
        self.assertNotIn(b"TerminateProcess(worker", entry)
        for marker in (b"class Sentinel", b"void SpawnSentinel()", b"DispatchSentinel(",
                       b"PROC_THREAD_ATTRIBUTE_JOB_LIST", b"PROC_THREAD_ATTRIBUTE_HANDLE_LIST",
                       b"IsProcessInJob(process,job", b"SetEvent(stop_.value)"):
            self.assertIn(marker, adapter)

    def test_source_count_bytes_hash_and_bounds_are_checked_before_write(self):
        missing = dict(self.inputs)
        missing.pop(review.CANDIDATE)
        changed = {**self.inputs, review.CANDIDATE: self.inputs[review.CANDIDATE] + b"// changed\n"}
        for inputs in (missing, {**self.inputs, "extra.hpp": b"x"}, changed,
                       {**self.inputs, review.CANDIDATE: b""},
                       {**self.inputs, review.CANDIDATE: b"x" * 524289},
                       {**self.inputs, review.CANDIDATE: "text"}):
            with self.subTest(inputs=len(inputs)), self.assertRaises(ValueError):
                review.stage_copy(self.destination, inputs, self.owner)
            self.assertFalse(self.destination.exists())

    def test_manifest_file_set_and_byte_length_cannot_be_relaxed(self):
        altered = dict(review.SOURCE_MANIFEST)
        altered[review.CANDIDATE] = {**altered[review.CANDIDATE], "bytes": len(self.inputs[review.CANDIDATE]) + 1}
        with patch.object(review, "SOURCE_MANIFEST", altered), self.assertRaisesRegex(ValueError, "PINNED_SOURCE_CHANGED"):
            review.validate_inputs(self.inputs)
        altered = dict(review.SOURCE_MANIFEST)
        altered.pop(review.CANDIDATE)
        with patch.object(review, "SOURCE_MANIFEST", altered), self.assertRaisesRegex(ValueError, "MANIFEST_FILE_SET"):
            review.validate_inputs(self.inputs)

    def test_include_escapes_and_binding_header_from_another_file_are_rejected(self):
        for include in (b"../../outside.hpp", b"/outside.hpp", b"C:/outside.hpp", b"..\\outside.hpp", b"\xff.hpp"):
            with self.subTest(include=include), self.assertRaises(ValueError):
                review.include_dependencies("header.hpp", b'#include "' + include + b'"\n')
        with self.assertRaisesRegex(ValueError, "UNEXPECTED_BINDINGS_INCLUDE"):
            review.include_dependencies(review.CANDIDATE, b'#include "../' + review.BINDINGS.encode() + b'"\n')

    def test_repinning_an_extra_include_does_not_expand_the_closed_set(self):
        changed = {**self.inputs, review.CANDIDATE: self.inputs[review.CANDIDATE] + b'#include "../outside.hpp"\n'}
        with patch.object(review, "SOURCE_MANIFEST", review.manifest(changed)), self.assertRaisesRegex(ValueError, "OUTSIDE_CLOSED_SOURCE_SET"):
            review.validate_inputs(changed)

    def test_repinning_an_omitted_new_header_still_fails_recursive_closure(self):
        changed = {**self.inputs, review.CANDIDATE: self.inputs[review.CANDIDATE].replace(
            b'#include "../a750p0_committed_supervisor_death_v1_windows.hpp"', b"// omitted")}
        self.assertNotEqual(changed, self.inputs)
        with patch.object(review, "SOURCE_MANIFEST", review.manifest(changed)), self.assertRaisesRegex(ValueError, "INCLUDE_CLOSURE_MISMATCH"):
            review.validate_inputs(changed)

    def test_checkout_bindings_and_source_symlinks_are_rejected(self):
        source_root = self.root / "source"
        source_root.mkdir()
        (source_root / review.BINDINGS).write_bytes(b"unexpected")
        with self.assertRaisesRegex(ValueError, "CHECKOUT_BINDINGS_FORBIDDEN"):
            review.verify_inputs(source_root)
        (source_root / review.BINDINGS).unlink()
        for name, raw in self.inputs.items():
            path = source_root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
        path = source_root / "a750p0_committed_worker_exit_v1.hpp"
        path.unlink()
        path.symlink_to(review.ROOT / path.name)
        with self.assertRaisesRegex(ValueError, "REPARSE"):
            review.verify_inputs(source_root)

    def test_hosted_context_rejects_local_self_hosted_and_missing_absolute_temp(self):
        env = {"GITHUB_ACTIONS": "true", "RUNNER_OS": "Windows", "RUNNER_ENVIRONMENT": "github-hosted",
               "RUNNER_TEMP": str(self.root), **self.owner}
        self.assertEqual(review.hosted_context(env, "nt"), (self.destination, self.owner))
        for key, value in (("GITHUB_ACTIONS", "false"), ("RUNNER_OS", "Linux"),
                           ("RUNNER_ENVIRONMENT", "self-hosted"), ("RUNNER_TEMP", ""), ("RUNNER_TEMP", "relative")):
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                review.hosted_context({**env, key: value}, "nt")
        with self.assertRaisesRegex(ValueError, "HOSTED_WINDOWS_ONLY"):
            review.hosted_context(env, "posix")

    def test_runner_temp_cannot_overlap_or_enclose_checkout(self):
        for parent in (review.ROOT, review.ROOT.parent, review.ROOT.parent.parent):
            env = {"GITHUB_ACTIONS": "true", "RUNNER_OS": "Windows", "RUNNER_ENVIRONMENT": "github-hosted",
                   "RUNNER_TEMP": str(parent), **self.owner}
            with self.subTest(parent=parent), self.assertRaisesRegex(ValueError, "OVERLAPS_CHECKOUT"):
                review.hosted_context(env, "nt")

    def test_owner_is_exact_ascii_positive_run_attempt_and_fixed_job(self):
        for owner in ({**self.owner, "GITHUB_RUN_ID": ""}, {**self.owner, "GITHUB_RUN_ID": "١٢٣"},
                      {**self.owner, "GITHUB_RUN_ID": "0"}, {**self.owner, "GITHUB_RUN_ATTEMPT": 1},
                      {**self.owner, "GITHUB_JOB": "another-job"}, {**self.owner, "extra": "yes"}):
            with self.subTest(owner=owner), self.assertRaisesRegex(ValueError, "OWNERSHIP"):
                review.validate_owner(owner)

    def test_local_mutating_cli_rejects_before_source_inspection(self):
        for operation in ("prepare", "verify", "cleanup"):
            with self.subTest(operation=operation), patch("sys.argv", ["review", operation]), \
                    patch.dict("os.environ", {}, clear=True), patch.object(review, "verify_inputs") as inputs, \
                    self.assertRaisesRegex(ValueError, "HOSTED_WINDOWS_ONLY"):
                review.main()
            inputs.assert_not_called()

    def test_check_cli_only_reads_and_prints_the_frozen_manifest(self):
        with patch("sys.argv", ["review", "check"]), patch.object(review, "hosted_context") as context, \
                contextlib.redirect_stdout(io.StringIO()) as output:
            review.main()
        context.assert_not_called()
        result = json.loads(output.getvalue())
        self.assertEqual(result["sources"], review.SOURCE_MANIFEST)

    def test_fixed_output_names_and_staging_name_only(self):
        for executable in ("writer.exe", "../writer.exe", "committed-supervisor-death-fixture.exe "):
            with self.subTest(executable=executable), self.assertRaisesRegex(ValueError, "FIXED_OUTPUT"):
                review.output_names(executable)
        with self.assertRaisesRegex(ValueError, "FIXED_STAGING"):
            review.stage_copy(self.root / "another-stage", self.inputs, self.owner)

    def test_staging_copies_all_bytes_unchanged_and_only_writer_has_fabricated_bindings(self):
        receipt = self.stage()
        for mode in ("readonly", "writer"):
            for name, raw in self.inputs.items():
                self.assertEqual((self.destination / mode / name).read_bytes(), raw)
        self.assertEqual((self.destination / "writer" / review.BINDINGS).read_bytes(), review.FIXTURE_BINDINGS)
        self.assertFalse((self.destination / "readonly" / review.BINDINGS).exists())
        self.assertIn(b"NOT ACTUAL GUEST IDENTITIES", review.FIXTURE_BINDINGS)
        self.assertEqual(receipt["source_transformations"], 0)
        for name in ("writer_executed", "readonly_executed", "guest_accessed", "production_authorized",
                     "runtime_activation_authorized", "binary_upload_authorized", "readonly_binding_header_present"):
            self.assertIs(receipt[name], False)

    def test_existing_directory_is_not_adopted(self):
        self.destination.mkdir()
        sentinel = self.destination / "untouched"
        sentinel.write_text("keep")
        with self.assertRaises(FileExistsError):
            self.stage()
        self.assertEqual(sentinel.read_text(), "keep")
        self.assertEqual(set(self.destination.iterdir()), {sentinel})

    def test_receipt_binds_every_identity_path_scope_and_json_type(self):
        receipt = self.stage()
        changed_receipts = ({**receipt, "stage_path": str(self.root / "other")},
                            {**receipt, "source_manifest_sha256": "0" * 64},
                            {**receipt, "bindings_sha256": "0" * 64},
                            {**receipt, "writer_executed": True}, {**receipt, "writer_executed": 0},
                            {**receipt, "source_transformations": False}, {**receipt, "extra": False})
        for changed in changed_receipts:
            (self.destination / "review.json").write_text(json.dumps(changed))
            with self.subTest(changed=changed), self.assertRaisesRegex(ValueError, "MISMATCH"):
                review.require_owner(self.destination, self.inputs, self.owner)
        (self.destination / "review.json").write_bytes(review.canonical(receipt))
        (self.destination / "owner.json").write_bytes(review.canonical({**self.owner, "GITHUB_RUN_ATTEMPT": "2"}))
        with self.assertRaisesRegex(ValueError, "MISMATCH"):
            review.require_owner(self.destination, self.inputs, self.owner)

    def test_duplicate_json_key_is_not_an_ownership_receipt(self):
        self.stage()
        (self.destination / "owner.json").write_text('{"GITHUB_RUN_ID":"123","GITHUB_RUN_ID":"123"}')
        with self.assertRaisesRegex(ValueError, "DUPLICATE_JSON_KEY"):
            review.require_owner(self.destination, self.inputs, self.owner)

    def test_staged_source_and_binding_tampering_are_rejected(self):
        self.stage()
        for name in ("writer/" + review.CANDIDATE, "readonly/a750p0_committed_worker_exit_v1.hpp",
                     "readonly/a750p0_committed_supervisor_death_v1.hpp",
                     "writer/a750p0_committed_supervisor_death_v1_windows.hpp", "writer/" + review.BINDINGS):
            path = self.destination / name
            raw = path.read_bytes()
            path.write_bytes(raw[:-1] + b"X")
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "STAGED_SOURCE_CHANGED"):
                review.verify_copy(self.destination, self.inputs, self.owner, require_outputs=False)
            path.write_bytes(raw)

    def test_extra_file_empty_directory_and_missing_output_are_rejected(self):
        self.stage()
        extra = self.destination / "unexpected.txt"
        extra.write_text("extra")
        with self.assertRaisesRegex(ValueError, "EXACT_STAGING_FILE_SET"):
            review.verify_copy(self.destination, self.inputs, self.owner, require_outputs=False)
        extra.unlink()
        extra.mkdir()
        with self.assertRaisesRegex(ValueError, "EXACT_STAGING_FILE_SET"):
            review.verify_copy(self.destination, self.inputs, self.owner, require_outputs=False)
        extra.rmdir()
        with self.assertRaisesRegex(ValueError, "EXACT_STAGING_FILE_SET"):
            self.verify_outputs()

    def test_cleanup_requires_owned_receipt_and_rejects_reparse_targets(self):
        self.stage()
        sentinel = self.root / "untouched"
        sentinel.write_text("keep")
        (self.destination / "link").symlink_to(sentinel)
        with self.assertRaisesRegex(ValueError, "REPARSE"):
            review.cleanup_copy(self.destination, self.inputs, self.owner)
        self.assertTrue(self.destination.exists())
        self.assertEqual(sentinel.read_text(), "keep")
        (self.destination / "link").unlink()
        with self.assertRaisesRegex(ValueError, "MISMATCH"):
            review.cleanup_copy(self.destination, self.inputs, {**self.owner, "GITHUB_RUN_ATTEMPT": "2"})
        review.cleanup_copy(self.destination, self.inputs, self.owner)
        self.assertFalse(self.destination.exists())
        review.cleanup_copy(self.destination, self.inputs, self.owner)

    def test_complete_fabricated_outputs_pass_all_static_gates_without_execution(self):
        self.stage()
        self.outputs()
        output = self.verify_outputs()
        self.assertIn("COMMITTED_SUPERVISOR_DEATH_COMPILED_STACK_REVIEW=", output)
        self.assertIn("COMMITTED_SUPERVISOR_DEATH_FIXTURE_COMPILED_STACK_REVIEW=", output)
        self.assertEqual(output.count("COMMITTED_SUPERVISOR_DEATH_COMPILED_IDENTITY="), 3)
        self.assertIn("COMMITTED_SUPERVISOR_DEATH_WRITER_AND_READONLY_EXECUTED=False", output)
        review.cleanup_copy(self.destination, self.inputs, self.owner)
        self.assertFalse(self.destination.exists())

    def test_writer_requires_every_api_and_correct_dll_origin(self):
        target = self.destination / "CNG-WfpLab-A750P0-Committed-Supervisor-Death-V1.exe"
        review.verify_writer_imports(writer_imports(target), target)
        for name in sorted(review.REQUIRED_WRITER_IMPORTS):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "REQUIRED_IMPORT_MISSING"):
                review.verify_writer_imports(writer_imports(target, missing=(name,)), target)
            wrong = "advapi32.dll" if "advapi32.dll" not in review.import_origin(name) else "kernel32.dll"
            with self.subTest(name=name, origin=wrong), self.assertRaisesRegex(ValueError, "WRONG_DLL"):
                review.verify_writer_imports(writer_imports(target, wrong_origin=(name, wrong)), target)

    def test_real_supervisor_death_writer_requires_sleep_from_kernel_only(self):
        self.assertIn("Sleep", review.REQUIRED_WRITER_IMPORTS)
        self.assertEqual(review.import_origin("Sleep"), {"kernel32.dll", "kernelbase.dll"})
        target = self.destination / "CNG-WfpLab-A750P0-Committed-Supervisor-Death-V1.exe"
        with self.assertRaisesRegex(ValueError, "REQUIRED_IMPORT_MISSING:Sleep"):
            review.verify_writer_imports(writer_imports(target, missing=("Sleep",)), target)
        for dll in ("advapi32.dll", "iphlpapi.dll", "fwpuclnt.dll"):
            with self.subTest(dll=dll), self.assertRaisesRegex(ValueError, "WRONG_DLL:Sleep"):
                review.verify_writer_imports(writer_imports(target, wrong_origin=("Sleep", dll)), target)

    def test_real_parent_kill_and_sentinel_require_exact_kernel_apis(self):
        target = self.destination / "CNG-WfpLab-A750P0-Committed-Supervisor-Death-V1.exe"
        for name in ("TerminateProcess", "IsProcessInJob", "SetEvent", "CreateEventW", "GetProcessId", "GetHandleInformation"):
            self.assertIn(name, review.REQUIRED_WRITER_IMPORTS)
            self.assertEqual(review.import_origin(name), {"kernel32.dll", "kernelbase.dll"})
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "REQUIRED_IMPORT_MISSING:" + name):
                review.verify_writer_imports(writer_imports(target, missing=(name,)), target)
            for dll in ("advapi32.dll", "iphlpapi.dll", "fwpuclnt.dll"):
                with self.subTest(name=name, dll=dll), self.assertRaisesRegex(ValueError, "WRONG_DLL:" + name):
                    review.verify_writer_imports(writer_imports(target, wrong_origin=(name, dll)), target)

    def test_writer_rejects_network_event_audit_registry_write_and_delete_imports(self):
        target = self.destination / "CNG-WfpLab-A750P0-Committed-Supervisor-Death-V1.exe"
        forbidden = ("FwpmNetEventEnum2", "FwpmNetEventSubscribe0", "FwpmFilterDeleteById0", "FwpmEngineSetOption0",
                     "AuditQuerySystemPolicy", "AuditSetSystemPolicy", "RegSetValueExW", "RegOpenKeyExW",
                     "socket", "connect", "WSAStartup", "GetExtendedTcpTable", "GetExtendedUdpTable", "WinHttpOpen")
        for name in forbidden:
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "FORBIDDEN_IMPORT"):
                review.verify_writer_imports(writer_imports(target, extra=(name,)), target)

    def test_writer_rejects_all_ordinals_unknown_dll_and_wrong_dump_target(self):
        target = self.destination / "CNG-WfpLab-A750P0-Committed-Supervisor-Death-V1.exe"
        for suffix, error in (("        Ordinal 23\n", "ORDINAL"),
                              ("    ws2_32.dll\n", "UNEXPECTED_IMPORT_DLL"),
                              ("    evil.dll\n", "UNEXPECTED_IMPORT_DLL")):
            with self.subTest(suffix=suffix), self.assertRaisesRegex(ValueError, error):
                review.verify_writer_imports(writer_imports(target) + suffix, target)
        with self.assertRaisesRegex(ValueError, "DUMP_EXACT_OUTPUT_PATH_MISMATCH"):
            review.verify_writer_imports(writer_imports(self.root / target.name), target)

    def test_pure_fixture_object_rejects_apis_even_when_defined_or_thunked(self):
        for name in ("FwpmEngineOpen0", "CreateProcessW", "RegGetValueW", "WaitForSingleObject", "Sleep",
                     "CreateFileMappingW", "GetExtendedTcpTable", "__imp_WaitForMultipleObjects",
                     "TerminateProcess", "ExitProcess", "IsProcessInJob", "SetEvent", "CreateEventW",
                     "GetProcessId", "GetProcessTimes", "GetCurrentProcess", "GetCurrentProcessId",
                     "GetExitCodeProcess", "GetHandleInformation", "QueryFullProcessImageNameW",
                     "SetInformationJobObject", "InitializeProcThreadAttributeList", "ResumeThread",
                     "__imp_IsProcessInJob", "__imp_SetEvent"):
            for section in (0, 1):
                with self.subTest(name=name, section=section), self.assertRaises(ValueError):
                    review.verify_fixture_object(coff([{"name": "main", "section": 1}, {"name": name, "section": section}]))

    def test_fixture_link_crt_exception_never_allows_direct_application_call(self):
        target = self.destination / "committed-supervisor-death-fixture.exe"
        for name in ("TerminateProcess", "ExitProcess", "GetCurrentProcess", "GetCurrentProcessId"):
            output = pure_imports(target, (name,))
            for dll in ("KERNEL32.dll", "KERNELBASE.dll"):
                with self.subTest(name=name, dll=dll):
                    review.verify_imports(pure_imports(target, (name,), dll), fabricated_exports(), target, "fixture", coff())
            for symbol in (name, "__imp_" + name):
                for section in (0, 1):
                    with self.subTest(symbol=symbol, section=section), self.assertRaises(ValueError):
                        review.verify_imports(output, fabricated_exports(), target, "fixture", coff([{"name": symbol, "section": section}]))
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "FORBIDDEN_IMPORT|FIXTURE_REAL_API_IMPORT"):
                review.verify_imports(pure_imports(target, (name,), "ADVAPI32.dll"), fabricated_exports(), target, "fixture", coff())

    def test_link_crt_exception_is_an_exact_four_symbol_kernel_allowlist(self):
        self.assertEqual(review.PURE_CRT_LINK_IMPORTS,
                         {"TerminateProcess", "ExitProcess", "GetCurrentProcess", "GetCurrentProcessId"})
        target = self.destination / "committed-supervisor-death-fixture.exe"
        for name in ("GetCurrentProcessToken", "GetCurrentProcessIdEx", "GetProcessId"):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "FIXTURE_REAL_API_IMPORT"):
                review.verify_imports(pure_imports(target, (name,)), fabricated_exports(), target, "fixture", coff())

    def test_fixture_imports_reject_activity_even_with_safe_application_object(self):
        target = self.destination / "committed-supervisor-death-fixture.exe"
        for name in ("WaitForSingleObject", "Sleep", "CreateFileMappingW", "CreateEventW", "SetEvent",
                     "IsProcessInJob", "GetProcessId", "GetHandleInformation", "GetExitCodeProcess",
                     "GetProcessTimes", "SetInformationJobObject", "TerminateJobObject"):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "FIXTURE_REAL_API_IMPORT"):
                review.verify_imports(pure_imports(target, (name,)), fabricated_exports(), target, "fixture", coff())

    def test_import_review_has_no_unrecognized_kind_fallback(self):
        target = self.destination / "committed-supervisor-death-fixture.exe"
        with self.assertRaisesRegex(ValueError, "UNKNOWN_OUTPUT_KIND"):
            review.verify_imports(pure_imports(target), fabricated_exports(), target, "other", coff())

    def test_nested_parent_stack_and_separate_worker_and_sentinel_stacks_are_reported(self):
        report = review.audit_stack(committed_object(), pe())
        self.assertEqual(report["pe_stack_reserve_bytes"], 1024 * 1024)
        self.assertEqual(report["unmodeled_headroom_bytes"], 128 * 1024)
        self.assertEqual(set(report["longest_compiled_chain_bytes"]), {"main", "worker", "sentinel_dispatch"})
        self.assertEqual(set(report["required_function_frames"]), set(NAMES))
        self.assertIn("nested_midpoint", report["reviewed_conservative_path_bytes"])
        self.assertIn("sentinel_creation", report["reviewed_conservative_path_bytes"])
        self.assertIn("sentinel_role", report["reviewed_conservative_path_bytes"])
        self.assertIs(report["runtime_stack_bound_proved"], False)
        self.assertIs(report["images_executed"], False)

    def test_multiple_nested_frames_cannot_hide_under_individual_frame_limit(self):
        raw = committed_object(frames={"fault_run": 320000, "observe": 300000, "reader_run": 320000})
        with self.assertRaisesRegex(ValueError, "COMPILED_CHAIN_BUDGET_EXCEEDED"):
            review.audit_stack(raw, pe())

    def test_worker_frame_is_audited_and_larger_link_stack_cannot_bypass_gate(self):
        with self.assertRaisesRegex(ValueError, "COMPILED_CHAIN_BUDGET_EXCEEDED"):
            review.audit_stack(committed_object(frames={"worker": 950000}), pe())
        for reserve in (0, 65536, 2 * 1024 * 1024):
            with self.subTest(reserve=reserve), self.assertRaisesRegex(ValueError, "EXPECTED_ONE_MIB_STACK_RESERVE"):
                review.audit_stack(committed_object(), pe(reserve))

    def test_sentinel_creation_and_independent_role_stack_are_both_budgeted(self):
        for label in ("sentinel_spawn", "sentinel_dispatch"):
            with self.subTest(label=label), self.assertRaisesRegex(ValueError, "COMPILED_CHAIN_BUDGET_EXCEEDED"):
                review.audit_stack(committed_object(frames={label: 950000}), pe())

    def test_every_required_anchor_must_be_unique_and_have_bound_unwind(self):
        for label in NAMES:
            names = {**NAMES, label: "unrelated_function"}
            with self.subTest(label=label), self.assertRaisesRegex(ValueError, "REQUIRED_COMMITTED_SUPERVISOR_DEATH_COMPILED_FRAME:" + label):
                review.audit_stack(committed_object(names=names), pe())
        for label in NAMES:
            name = NAMES[label] if label == "main" else NAMES[label] + "Other"
            names = {**NAMES, "duplicate_" + label: name}
            with self.subTest(duplicate=label), self.assertRaises(ValueError):
                review.audit_stack(committed_object(names=names), pe())
            raw = bytearray(committed_object())
            index = list(NAMES).index(label) * 3 + 2
            raw[20 + index * 40:28 + index * 40] = b".ignored"
            with self.subTest(unwind=label), self.assertRaisesRegex(ValueError, "REQUIRED_COMMITTED_SUPERVISOR_DEATH_COMPILED_FRAME:" + label):
                review.audit_stack(bytes(raw), pe())

    def test_legacy_worker_exit_anchors_cannot_substitute_for_supervisor_death_paths(self):
        legacy = {
            "worker": "?CommittedWorker@Fake@@", "observe": "?ObserveCommitted@Fake@@",
            "fault_hook": "??RCommittedFaultHook@Fake@@",
            "fault_run": "??$RunObserved@UCommittedPayload@Fake@@UCommittedFaultHook@Fake@@",
            "reader_run": "??$RunObserved@UCommittedPayload@Fake@@UCommittedObserverHook@Fake@@",
        }
        for label, name in legacy.items():
            with self.subTest(label=label), self.assertRaisesRegex(
                    ValueError, "REQUIRED_COMMITTED_SUPERVISOR_DEATH_COMPILED_FRAME:" + label):
                review.audit_stack(committed_object(names={**NAMES, label: name}), pe())

    def test_legacy_deadline_anchors_cannot_substitute_for_supervisor_death_paths(self):
        legacy = {
            "worker": "?DeadlineWorker@Fake@@", "observe": "?ObserveDeadline@Fake@@",
            "fault_hook": "??RDeadlineFaultHook@Fake@@",
            "fault_run": "??$RunObserved@UDeadlinePayload@Fake@@UDeadlineFaultHook@Fake@@",
            "reader_run": "??$RunObserved@UDeadlinePayload@Fake@@UDeadlineObserverHook@Fake@@",
        }
        for label, name in legacy.items():
            with self.subTest(label=label), self.assertRaisesRegex(
                    ValueError, "REQUIRED_COMMITTED_SUPERVISOR_DEATH_COMPILED_FRAME:" + label):
                review.audit_stack(committed_object(names={**NAMES, label: name}), pe())

    def test_actual_new_fault_runner_and_frozen_reader_runner_namespaces_are_required(self):
        replacements = {
            "fault_run": NAMES["fault_run"].replace("RunFault", "RunObserved"),
            "reader_run": NAMES["reader_run"].replace("committed_worker_exit_v1", "committed_supervisor_death_v1"),
            "sentinel_spawn": NAMES["sentinel_spawn"].replace("committed_supervisor_death_v1", "committed_worker_exit_v1"),
            "sentinel_dispatch": NAMES["sentinel_dispatch"].replace("committed_supervisor_death_v1", "committed_deadline_v1"),
        }
        for label, name in replacements.items():
            with self.subTest(label=label), self.assertRaisesRegex(
                    ValueError, "REQUIRED_COMMITTED_SUPERVISOR_DEATH_COMPILED_FRAME:" + label):
                review.audit_stack(committed_object(names={**NAMES, label: name}), pe())

    def test_required_anchor_cannot_be_disconnected_from_main(self):
        edges = {**EDGES, "main": ("observe", "worker")}
        with self.assertRaisesRegex(ValueError, "REQUIRED_COMMITTED_SUPERVISOR_DEATH_PATH_NOT_REACHABLE:fault_hook"):
            review.audit_stack(committed_object(edges=edges), pe())

    def test_actual_sentinel_spawn_and_independent_dispatch_root_must_be_main_reachable(self):
        for label in ("sentinel_spawn", "sentinel_dispatch"):
            edges = {**EDGES, "main": tuple(x for x in EDGES["main"] if x != label)}
            with self.subTest(label=label), self.assertRaisesRegex(
                    ValueError, "REQUIRED_COMMITTED_SUPERVISOR_DEATH_PATH_NOT_REACHABLE:" + label):
                review.audit_stack(committed_object(edges=edges), pe())

    def test_each_nested_midpoint_edge_is_required_even_when_all_anchors_are_globally_reachable(self):
        for label in ("fault_run", "fault_hook", "observe"):
            edges = {**EDGES, label: (),
                     "main": ("worker", "fault_run", "fault_hook", "observe", "sentinel_dispatch"),
                     "worker": ("reader_run",), "reader_run": ("verify_image",),
                     "sentinel_dispatch": ("sentinel_spawn", "own_image")}
            with self.subTest(label=label), self.assertRaisesRegex(ValueError, "NESTED_MIDPOINT_PATH_NOT_REACHABLE"):
                review.audit_stack(committed_object(edges=edges), pe())

    def test_recursive_compiled_call_graph_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "RECURSIVE_COMPILED_GRAPH"):
            review.audit_stack(committed_object(edges={**EDGES, "own_image": ("fault_run",)}), pe())

    def test_portable_fixture_stack_budget_is_gated_before_execution(self):
        report = review.audit_fixture_stack(fixture_object(), pe())
        self.assertIs(report["images_executed"], False)
        with self.assertRaisesRegex(ValueError, "FIXTURE_COMPILED_CHAIN_BUDGET_EXCEEDED"):
            review.audit_fixture_stack(fixture_object({"main": 950000}), pe())
        with self.assertRaisesRegex(ValueError, "FIXTURE_MAIN_COMPILED_FRAME_REQUIRED"):
            review.audit_fixture_stack(committed_object(), pe())

    def test_malformed_coff_relocation_unwind_and_pe_are_rejected(self):
        for raw in (b"", b"MZ" + b"\0" * 80, committed_object()[:80]):
            with self.subTest(raw=len(raw)), self.assertRaises(ValueError):
                review.audit_stack(raw, pe())
        raw, offsets = stack_fixture(edges=EDGES, names=NAMES)
        malformed = bytearray(raw)
        struct.pack_into("<I", malformed, offsets[("main", ".text$mn")][1] + 4, 99999)
        with self.assertRaisesRegex(ValueError, "RELOCATION_REFERENCE"):
            review.audit_stack(bytes(malformed), pe())
        malformed = bytearray(raw)
        malformed[offsets[("fault_hook", ".xdata")][0]] = 2
        with self.assertRaisesRegex(ValueError, "UNWIND_VERSION_OR_FLAGS"):
            review.audit_stack(bytes(malformed), pe())
        with self.assertRaises(ValueError):
            review.audit_stack(raw, pe()[:-1])


if __name__ == "__main__":
    unittest.main()

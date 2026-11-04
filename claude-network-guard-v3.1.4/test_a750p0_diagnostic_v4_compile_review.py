"""Pure temporary-file and fabricated-binary checks; no native build or execution."""
import contextlib
import io
import json
from pathlib import Path
import re
import struct
import tempfile
import types
import unittest
from unittest.mock import patch

import a750p0_diagnostic_v4_compile_review as review
from test_a750p0_diagnostic_coff_review import coff
from test_a750p0_v3_link_review import fabricated_pe as base_fabricated_pe, fabricated_exports
from test_a750p0_diagnostic_v4_stack_review import fixture as stack_fixture


def fabricated_pe():
    content = bytearray(base_fabricated_pe())
    pe_offset = struct.unpack_from("<I", content, 60)[0]
    struct.pack_into("<Q", content, pe_offset + 24 + 72, 1024 * 1024)
    return bytes(content)


def fabricated_imports(target, *, writer=True, extra=(), dll="KERNEL32.dll"):
    names = (review.linked.REQUIRED_IMPORTS if writer else {"GetStdHandle", "WriteFile"}) | set(extra)
    return (f"Dump of file {target}\n\n  Section contains the following imports:\n\n"
            f"    {dll}\n" + "".join(f"        {index:X} {name}\n" for index, name in enumerate(sorted(names))))


class DiagnosticV4CompileReviewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inputs = review.verify_inputs()

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="cng-v4-static-tests-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.destination = self.root / review.STAGING_NAME
        self.owner = {"GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "1", "GITHUB_JOB": review.JOB_NAME}

    def stage(self):
        return review.stage_copy(self.destination, self.inputs, self.owner)

    def outputs(self):
        for mode in review.MODES:
            object_name, executable_name, imports_name = review.output_names(mode)
            (self.destination / object_name).write_bytes(
                coff() if mode == "readonly" else stack_fixture()[0])
            (self.destination / executable_name).write_bytes(fabricated_pe())
            (self.destination / imports_name).write_text(
                fabricated_imports(self.destination / executable_name, writer=mode == "writer"), encoding="utf-8")
        (self.destination / review.WINSOCK_EXPORTS_NAME).write_text(fabricated_exports(), encoding="utf-8")

    def verify_linked(self):
        with contextlib.redirect_stdout(io.StringIO()) as result:
            review.verify_copy(self.destination, self.inputs, self.owner, require_linked=True)
        return result.getvalue()

    def test_repository_exact_pins_and_recursive_closure(self):
        self.assertEqual(len(self.inputs), 13)
        self.assertEqual(set(self.inputs), set(review.SOURCE_MANIFEST))
        self.assertEqual(review.digest(self.inputs[review.CANDIDATE]),
                         "D0A3E4522C8212E863B2F9A75386BBD09A8A81D9C160DDCC83DF1A7569E75DAA")
        for relative, content in self.inputs.items():
            self.assertEqual(review.SOURCE_MANIFEST[relative], {"sha256": review.digest(content), "bytes": len(content)})
        self.assertFalse((review.ROOT / review.BINDINGS).exists())

    def test_listener_role_reaches_guarded_dispatch_before_cli_rejection(self):
        review.validate_listener_role_flow(self.inputs[review.CANDIDATE])

    def test_seventh_run_stale_outer_listener_argument_is_rejected(self):
        source = self.inputs[review.CANDIDATE]
        broken = source.replace(b'wcscmp(argv[1], kDiagnosticListenerRole) == 0',
                                b'wcscmp(argv[1], L"--p0-listener") == 0')
        self.assertNotEqual(source, broken)
        with self.assertRaisesRegex(ValueError, "LISTENER_ROLE_FLOW_MISMATCH"):
            review.validate_listener_role_flow(broken)

    def test_listener_spawn_and_inner_dispatch_must_use_the_same_role(self):
        source = self.inputs[review.CANDIDATE]
        for before, after in ((b'command+=kDiagnosticListenerRole;', b'command+=L"--wrong-role";'),
                              (b'wcscmp(argv[1],kDiagnosticListenerRole)!=0',
                               b'wcscmp(argv[1],L"--wrong-role")!=0')):
            with self.subTest(before=before):
                broken = source.replace(before, after)
                self.assertNotEqual(source, broken)
                with self.assertRaisesRegex(ValueError, "LISTENER_ROLE_FLOW_MISMATCH"):
                    review.validate_listener_role_flow(broken)

    def test_listener_dispatch_keeps_vm_and_zero_adapter_guards(self):
        source = self.inputs[review.CANDIDATE]
        marker = source.index(b'int wmain(')
        for guard in (b'RequireHyperVGuest();', b'RequireNoLiveNetworkAdapters();'):
            with self.subTest(guard=guard):
                broken = source[:marker] + source[marker:].replace(guard, b'', 1)
                with self.assertRaisesRegex(ValueError, "LISTENER_ROLE_FLOW_MISMATCH"):
                    review.validate_listener_role_flow(broken)

    def test_context_refuses_local_non_windows_self_hosted_and_missing_temp(self):
        environ = {"GITHUB_ACTIONS": "true", "RUNNER_OS": "Windows", "RUNNER_ENVIRONMENT": "github-hosted",
                   "RUNNER_TEMP": str(self.root), **self.owner}
        self.assertEqual(review.hosted_destination(environ, "nt"), self.destination)
        for changed, platform in ((environ, "posix"), ({**environ, "GITHUB_ACTIONS": "false"}, "nt"),
                                  ({**environ, "RUNNER_OS": "Linux"}, "nt"),
                                  ({**environ, "RUNNER_ENVIRONMENT": "self-hosted"}, "nt"),
                                  ({**environ, "RUNNER_TEMP": ""}, "nt")):
            with self.subTest(platform=platform, changed=changed), self.assertRaises(ValueError):
                review.hosted_destination(changed, platform)

    def test_context_rejects_checkout_overlap_in_both_directions(self):
        for temporary in (review.ROOT.parent, review.ROOT, review.ROOT.parent.parent):
            environ = {"GITHUB_ACTIONS": "true", "RUNNER_OS": "Windows", "RUNNER_ENVIRONMENT": "github-hosted",
                       "RUNNER_TEMP": str(temporary)}
            with self.subTest(temporary=temporary), self.assertRaisesRegex(ValueError, "OVERLAPS_CHECKOUT"):
                review.hosted_destination(environ, "nt")

    def test_owner_requires_exact_job_positive_ascii_run_and_attempt(self):
        self.assertEqual(review.hosted_owner(self.owner), self.owner)
        for owner in ({**self.owner, "GITHUB_JOB": "windows-v3-writer-link-review"},
                      {**self.owner, "GITHUB_RUN_ID": ""}, {**self.owner, "GITHUB_RUN_ID": "١٢٣"},
                      {**self.owner, "GITHUB_RUN_ATTEMPT": "0"}, {**self.owner, "GITHUB_RUN_ATTEMPT": 1},
                      {**self.owner, "unexpected": "yes"}):
            with self.subTest(owner=owner), self.assertRaisesRegex(ValueError, "OWNERSHIP"):
                review.validate_owner(owner)

    def test_revoked_cli_refuses_before_paths_and_every_operation(self):
        for operation in ("prepare", "verify", "cleanup"):
            with self.subTest(operation=operation), patch("sys.argv", ["v4-review", operation]), \
                    patch.object(review, "COMPILE_REVIEW_AUTHORIZATION", "REVOKED"), \
                    patch.object(review, "hosted_destination") as destination, \
                    patch.object(review, "hosted_owner") as owner, self.assertRaisesRegex(ValueError, "NOT_GRANTED"):
                review.main()
            destination.assert_not_called()
            owner.assert_not_called()

    def test_local_cli_refuses_before_source_inspection(self):
        for operation in ("prepare", "verify", "cleanup"):
            with self.subTest(operation=operation), patch("sys.argv", ["v4-review", operation]), \
                    patch.dict("os.environ", self.owner, clear=True), \
                    patch.object(review, "verify_inputs") as inputs, self.assertRaisesRegex(ValueError, "HOSTED_WINDOWS"):
                review.main()
            inputs.assert_not_called()

    def test_source_file_set_digest_and_byte_length_all_enforced_before_write(self):
        changed = dict(self.inputs)
        changed[review.CANDIDATE] += b"// changed\n"
        missing = dict(self.inputs)
        missing.pop("a750p0_matrix.hpp")
        extra = {**self.inputs, "extra.hpp": b"// unexpected\n"}
        for inputs in (changed, missing, extra):
            with self.subTest(files=len(inputs)), self.assertRaisesRegex(ValueError, "SOURCE_"):
                review.stage_copy(self.destination, inputs, self.owner)
            self.assertFalse(self.destination.exists())
        manifest = {**review.SOURCE_MANIFEST, review.CANDIDATE: {
            **review.SOURCE_MANIFEST[review.CANDIDATE], "bytes": 98532}}
        with patch.object(review, "SOURCE_MANIFEST", manifest), self.assertRaisesRegex(ValueError, "IDENTITY"):
            review.validate_inputs(self.inputs)

    def test_extra_include_rejected_even_with_new_matching_digest(self):
        inputs = dict(self.inputs)
        inputs[review.CANDIDATE] += b'#include "../unexpected.hpp"\n'
        manifest = {**review.SOURCE_MANIFEST, review.CANDIDATE: {
            "sha256": review.digest(inputs[review.CANDIDATE]), "bytes": len(inputs[review.CANDIDATE])}}
        with patch.object(review, "SOURCE_MANIFEST", manifest), self.assertRaisesRegex(ValueError, "OUTSIDE_PINNED_CLOSURE"):
            review.validate_inputs(inputs)

    def test_unreachable_source_and_missing_fixture_include_rejected(self):
        inputs = {**self.inputs, "unreachable.hpp": b"// no include\n"}
        manifest = {**review.SOURCE_MANIFEST, "unreachable.hpp": {
            "sha256": review.digest(inputs["unreachable.hpp"]), "bytes": len(inputs["unreachable.hpp"])}}
        with patch.object(review, "SOURCE_MANIFEST", manifest), self.assertRaisesRegex(ValueError, "OUTSIDE_INCLUDE_CLOSURE"):
            review.validate_inputs(inputs)
        inputs = dict(self.inputs)
        inputs[review.CANDIDATE] = inputs[review.CANDIDATE].replace(
            b'#include "../a750p0_diagnostic_guest_bindings.hpp"', b"// fixture omitted")
        manifest = {**review.SOURCE_MANIFEST, review.CANDIDATE: {
            "sha256": review.digest(inputs[review.CANDIDATE]), "bytes": len(inputs[review.CANDIDATE])}}
        with patch.object(review, "SOURCE_MANIFEST", manifest), self.assertRaisesRegex(ValueError, "SINGLE_FIXTURE"):
            review.validate_inputs(inputs)

    def test_include_path_escape_and_fixture_from_other_header_rejected(self):
        for include in (b"../../outside.hpp", b"/outside.hpp", b"C:/outside.hpp", b"..\\outside.hpp", b"\xff.hpp"):
            with self.subTest(include=include), self.assertRaises(ValueError):
                review.include_dependencies("header.hpp", b'#include "' + include + b'"\n')
        with self.assertRaisesRegex(ValueError, "FIXTURE_INCLUDE_OUTSIDE_CANDIDATE"):
            review.include_dependencies("header.hpp", b'#include "a750p0_diagnostic_guest_bindings.hpp"\n')

    def test_fake_fixture_is_only_in_owned_writer_tree_and_has_no_activation(self):
        receipt = self.stage()
        fixture = self.destination / "writer" / review.BINDINGS
        self.assertEqual(fixture.read_bytes(), review.FIXTURE_BINDINGS)
        self.assertFalse((self.destination / "readonly" / review.BINDINGS).exists())
        self.assertFalse((review.ROOT / review.BINDINGS).exists())
        self.assertIn(b"NOT ACTUAL GUEST IDENTITIES", fixture.read_bytes())
        for basename in (b"CNG-LabProbe-Diagnostic-V2-Target.exe", b"CNG-LabProbe-Diagnostic-V2-NonTarget.exe"):
            self.assertIn(basename, fixture.read_bytes())
        self.assertNotIn(b"I_ACKNOWLEDGE_ISOLATED_VM", fixture.read_bytes())
        self.assertNotIn(b"#define CNG_ENABLE_LAB_APPLY", fixture.read_bytes())
        self.assertEqual(len(re.findall(rb'char k\w+Sha256\[\] = "[0-9a-f]{64}";', fixture.read_bytes())), 4)
        self.assertIn(b"kTargetAppIdBytes = 4;", fixture.read_bytes())
        self.assertFalse(receipt["writer_bindings"]["actual_guest_identities"])
        for key in ("execution_authorized", "upload_authorized", "guest_access_authorized",
                    "wfp_operations_authorized", "runtime_activation_authorized"):
            self.assertIs(receipt[key], False)

    def test_sources_are_identical_in_both_modes_and_build_gates_are_preserved(self):
        self.stage()
        for mode in review.MODES:
            for relative, content in self.inputs.items():
                self.assertEqual((self.destination / mode / relative).read_bytes(), content)
        candidate = self.inputs[review.CANDIDATE]
        self.assertIn(b"#if defined(CNG_ENABLE_LAB_APPLY) && !defined(CNG_ACK_LAB_BUILD)", candidate)
        self.assertIn(b"#if defined(CNG_ENABLE_LAB_APPLY) && !defined(CNG_ACK_DIAGNOSTIC_V4_BINDINGS)", candidate)
        self.assertIn(b'#if defined(CNG_ENABLE_LAB_APPLY)\n#include "../a750p0_diagnostic_guest_bindings.hpp"\n#endif', candidate)

    def test_checkout_binding_header_is_rejected_even_when_not_an_input(self):
        source_root = self.root / "sources"
        source_root.mkdir()
        (source_root / review.BINDINGS).write_bytes(review.FIXTURE_BINDINGS)
        with self.assertRaisesRegex(ValueError, "BINDINGS_PRESENT_IN_CHECKOUT"):
            review.verify_inputs(source_root)

    def test_existing_destination_is_not_adopted_or_modified(self):
        self.destination.mkdir()
        sentinel = self.destination / "untouched"
        sentinel.write_text("keep")
        with self.assertRaises(FileExistsError):
            self.stage()
        self.assertEqual(sentinel.read_text(), "keep")
        self.assertEqual(set(self.destination.iterdir()), {sentinel})

    def test_receipt_binds_paths_hashes_scope_and_run(self):
        receipt = self.stage()
        self.assertEqual(receipt["stage_path"], str(self.destination))
        self.assertEqual(receipt["source_manifest_sha256"], review.digest(review.canonical(review.SOURCE_MANIFEST)))
        self.assertEqual(receipt["writer_bindings"]["sha256"], review.digest(review.FIXTURE_BINDINGS))
        self.assertEqual(receipt["source_transformations"], 0)
        self.assertEqual(receipt["build_defines"]["readonly"], [])
        self.assertEqual(len(receipt["build_defines"]["writer"]), 3)
        review.require_owner(self.destination, self.owner)
        for changed in ({**receipt, "stage_path": str(self.root / "elsewhere")},
                        {**receipt, "execution_authorized": True},
                        {**receipt, "source_manifest_sha256": "0" * 64},
                        {**receipt, "writer_bindings": {**receipt["writer_bindings"], "sha256": "0" * 64}},
                        {**receipt, "extra": True}):
            (self.destination / "review.json").write_text(json.dumps(changed))
            with self.subTest(changed=changed), self.assertRaisesRegex(ValueError, "MISMATCH"):
                review.require_owner(self.destination, self.owner)
        (self.destination / "review.json").write_bytes(review.canonical(receipt))

    def test_source_and_fake_fixture_tampering_rejected(self):
        self.stage()
        for relative in ("writer/" + review.CANDIDATE, "readonly/a750p0_matrix.hpp", "writer/" + review.BINDINGS):
            path = self.destination / relative
            original = path.read_bytes()
            path.write_bytes(original[:-1] + b"X")
            with self.subTest(relative=relative), self.assertRaisesRegex(ValueError, "STAGED_SOURCE_CHANGED"):
                review.verify_copy(self.destination, self.inputs, self.owner, require_linked=False)
            path.write_bytes(original)

    def test_unexpected_files_empty_dirs_and_missing_outputs_rejected(self):
        self.stage()
        extra = self.destination / "unexpected.obj"
        extra.write_bytes(b"unreviewed")
        with self.assertRaisesRegex(ValueError, "FILE_OR_DIRECTORY_SET"):
            review.verify_copy(self.destination, self.inputs, self.owner, require_linked=False)
        extra.unlink()
        extra.mkdir()
        with self.assertRaisesRegex(ValueError, "FILE_OR_DIRECTORY_SET"):
            review.verify_copy(self.destination, self.inputs, self.owner, require_linked=False)
        extra.rmdir()
        with self.assertRaisesRegex(ValueError, "FILE_OR_DIRECTORY_SET"):
            self.verify_linked()

    def test_fabricated_outputs_pass_static_checks_and_report_hashes_only(self):
        self.stage()
        self.outputs()
        output = self.verify_linked()
        for mode in review.MODES:
            self.assertIn("A750P0_DIAGNOSTIC_V4_" + mode.upper() + "_EXE_SHA256=" + review.digest(fabricated_pe()), output)
        self.assertIn("FABRICATED_COMPILE_FIXTURE_NOT_ACTUAL_GUEST_IDENTITIES", output)

    def test_writer_stack_budget_rejects_large_fixed_frames(self):
        self.stage()
        self.outputs()
        path = self.destination / review.output_names("writer")[0]
        path.write_bytes(stack_fixture(frames={"main": 1024 * 1024})[0])
        with self.assertRaisesRegex(ValueError, "COMPILED_CHAIN_BUDGET_EXCEEDED"):
            self.verify_linked()

    def test_coff_and_pe_refusals_are_reused(self):
        self.stage()
        self.outputs()
        object_path = self.destination / review.output_names("writer")[0]
        original = object_path.read_bytes()
        for bad in (b"", fabricated_pe(), struct.pack("<HHIIIHH", 0x14c, 1, 0, 0, 0, 0, 0),
                    struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 240, 2)):
            object_path.write_bytes(bad)
            with self.subTest(kind="object"), self.assertRaises(ValueError):
                self.verify_linked()
        object_path.write_bytes(original)
        executable_path = self.destination / review.output_names("writer")[1]
        for offset, fmt, value in ((0x84, "H", 0x14c), (0x96, "H", 0x2022), (0x98 + 68, "H", 2),
                                   (0x98 + 70, "H", 0x100), (0x98 + 16, "I", 0)):
            bad = bytearray(fabricated_pe())
            struct.pack_into("<" + fmt, bad, offset, value)
            executable_path.write_bytes(bad)
            with self.subTest(kind="pe", offset=offset), self.assertRaises(ValueError):
                self.verify_linked()

    def test_writer_import_policy_preserves_required_and_forbidden_screen(self):
        target = self.destination / review.output_names("writer")[1]
        imports = fabricated_imports(target)
        exports = fabricated_exports()
        review.verify_imports(imports, exports, target, "writer")
        for bad in (imports.replace("FwpmFilterAdd0", "UnrelatedFunction"),
                    imports.replace("KERNEL32.dll", "WINHTTP.dll"),
                    fabricated_imports(target, extra=("FwpmEngineSetOption0",)),
                    fabricated_imports(target, extra=("RegSetValueExW",)),
                    imports + "    C:\\outside\\unexpected.dll\n"):
            with self.subTest(bad=bad[-100:]), self.assertRaises(ValueError):
                review.verify_imports(bad, exports, target, "writer")

    def test_readonly_imports_refuse_lab_symbols_and_policy_mutations(self):
        target = self.destination / review.output_names("readonly")[1]
        imports = fabricated_imports(target, writer=False)
        exports = fabricated_exports()
        review.verify_imports(imports, exports, target, "readonly")
        for symbol in ("FwpmEngineOpen0", "FwpmFilterAdd0", "WSAStartup", "CreateProcessW", "CreateJobObjectW",
                       "GetExtendedTcpTable", "GetExtendedUdpTable", "RegGetValueW", "WinHttpOpen", "bind",
                       "TerminateProcess"):
            with self.subTest(symbol=symbol), self.assertRaisesRegex(ValueError, "FORBIDDEN_IMPORT"):
                review.verify_imports(fabricated_imports(target, writer=False, extra=(symbol,)), exports, target, "readonly")
        for bad in (imports.replace("KERNEL32.dll", "outside.dll"), imports + "    C:\\outside\\a.dll\n",
                    imports + "        Ordinal 731\n", imports.replace("WriteFile", "").replace("GetStdHandle", ""),
                    imports.replace("Section contains the following imports:", "")):
            with self.subTest(bad=bad[-100:]), self.assertRaises(ValueError):
                review.verify_imports(bad, exports, target, "readonly")

    def test_readonly_link_added_termination_requires_the_validated_application_object(self):
        target = self.destination / review.output_names("readonly")[1]
        imports = fabricated_imports(target, writer=False, extra=("TerminateProcess",))
        with self.assertRaisesRegex(ValueError, "READONLY_FORBIDDEN_IMPORT:TerminateProcess"):
            review.verify_imports(imports, fabricated_exports(), target, "readonly")
        for dll in ("KERNEL32.dll", "KERNELBASE.dll"):
            with self.subTest(dll=dll), contextlib.redirect_stdout(io.StringIO()) as output:
                review.verify_imports(imports.replace("KERNEL32.dll", dll), fabricated_exports(),
                                      target, "readonly", payload_object=coff())
            self.assertIn("READONLY_LINK_ADDED_IMPORT=" + dll.casefold() + ":TerminateProcess", output.getvalue())

    def test_readonly_link_added_termination_rejects_a_different_or_mixed_dll_origin(self):
        target = self.destination / review.output_names("readonly")[1]
        normal = fabricated_imports(target, writer=False)
        cases = [normal + "    ADVAPI32.dll\n        A TerminateProcess\n",
                 normal + "    VCRUNTIME140.dll\n        A TerminateProcess\n",
                 fabricated_imports(target, writer=False, extra=("TerminateProcess",)) +
                 "    ADVAPI32.dll\n        A TerminateProcess\n"]
        for imports in cases:
            with self.subTest(imports=imports), self.assertRaisesRegex(ValueError, "READONLY_FORBIDDEN_IMPORT:TerminateProcess"):
                review.verify_imports(imports, fabricated_exports(), target, "readonly", payload_object=coff())

    def test_readonly_link_added_termination_rejects_named_import_without_dll(self):
        target = self.destination / review.output_names("readonly")[1]
        imports = fabricated_imports(target, writer=False)
        imports = imports.replace("    KERNEL32.dll", "        A TerminateProcess\n    KERNEL32.dll")
        with self.assertRaisesRegex(ValueError, "READONLY_IMPORT_WITHOUT_DLL"):
            review.verify_imports(imports, fabricated_exports(), target, "readonly", payload_object=coff())

    def test_readonly_object_rejects_direct_and_decorated_termination_with_or_without_pe_import(self):
        target = self.destination / review.output_names("readonly")[1]
        for symbol in ("TerminateProcess", "__imp_TerminateProcess", "__IMP_tErMiNaTePrOcEsS",
                       "_TerminateProcess@8", "__imp__TerminateProcess@8"):
            for extra in ((), ("TerminateProcess",)):
                with self.subTest(symbol=symbol, extra=extra), self.assertRaisesRegex(ValueError, "FORBIDDEN_SYMBOL"):
                    review.verify_imports(fabricated_imports(target, writer=False, extra=extra),
                        fabricated_exports(), target, "readonly", payload_object=coff([{"name": symbol}]))

    def test_readonly_object_screens_all_primary_symbols_with_its_stricter_policy(self):
        for symbol in ("__imp_WSAStartup", "__imp_socket", "__imp_CreateJobObjectW", "__imp_AssignProcessToJobObject",
                       "__imp_GetExtendedTcpTable", "_bind@12", "__imp_UpdateProcThreadAttribute"):
            for storage, section in ((2, 0), (2, 1), (3, 1)):
                with self.subTest(symbol=symbol, storage=storage, section=section), \
                        self.assertRaisesRegex(ValueError, "READONLY_FORBIDDEN_OBJECT_SYMBOL"):
                    review.verify_readonly_object(coff([{"name": symbol, "storage": storage, "section": section}]))

    def test_readonly_object_requires_full_structural_review_even_without_termination_import(self):
        target = self.destination / review.output_names("readonly")[1]
        for content in (b"", struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 0, 0), fabricated_pe()):
            with self.subTest(content=content[:20]), self.assertRaisesRegex(ValueError, "DIAGNOSTIC_COFF_"):
                review.verify_imports(fabricated_imports(target, writer=False), fabricated_exports(),
                                      target, "readonly", payload_object=content)

    def test_other_readonly_pe_imports_still_fail_with_a_safe_application_object(self):
        target = self.destination / review.output_names("readonly")[1]
        for symbol in ("FwpmEngineOpen0", "WSAStartup", "CreateProcessW", "CreateJobObjectW",
                       "GetExtendedTcpTable", "RegSetValueExW", "bind"):
            with self.subTest(symbol=symbol), contextlib.redirect_stdout(io.StringIO()), \
                    self.assertRaisesRegex(ValueError, "READONLY_FORBIDDEN_IMPORT:" + symbol):
                review.verify_imports(fabricated_imports(target, writer=False, extra=("TerminateProcess", symbol)),
                    fabricated_exports(), target, "readonly", payload_object=coff())

    def test_owned_copy_binds_readonly_import_exception_to_its_exact_object(self):
        self.stage()
        self.outputs()
        object_name, executable_name, imports_name = review.output_names("readonly")
        (self.destination / imports_name).write_text(fabricated_imports(
            self.destination / executable_name, writer=False, extra=("TerminateProcess",)), encoding="utf-8")
        output = self.verify_linked()
        self.assertIn("READONLY_APPLICATION_COFF_REVIEW=", output)
        self.assertIn("READONLY_LINK_ADDED_IMPORT=kernel32.dll:TerminateProcess", output)
        (self.destination / object_name).write_bytes(coff([{"name": "__imp_TerminateProcess"}]))
        with self.assertRaisesRegex(ValueError, "FORBIDDEN_SYMBOL:__imp_TerminateProcess"):
            self.verify_linked()

    def test_import_dump_requires_exact_path_not_just_basename(self):
        target = self.destination / review.output_names("writer")[1]
        imports = fabricated_imports(target)
        for bad in (imports.replace(str(target), str(self.root / target.name)),
                    imports.replace(str(target), target.name), imports + f"Dump of file {target}\n"):
            with self.subTest(bad=bad[:120]), self.assertRaisesRegex(ValueError, "EXACT_OUTPUT_PATH_MISMATCH"):
                review.verify_imports(bad, fabricated_exports(), target, "writer")

    def test_writer_ordinal_resolution_requires_same_runner_export_evidence(self):
        target = self.destination / review.output_names("writer")[1]
        imports = fabricated_imports(target)
        imports = "\n".join(line for line in imports.splitlines() if not line.endswith(" WSAStartup")) + "\n"
        imports += "    WS2_32.dll\n        Ordinal 731\n"
        with contextlib.redirect_stdout(io.StringIO()):
            review.verify_imports(imports, fabricated_exports(), target, "writer")
        for exports in (fabricated_exports(ordinal=732), fabricated_exports(name="OtherFunction"),
                        fabricated_exports().replace("ws2_32.dll", "unrelated.dll"),
                        fabricated_exports() + "        731 1 00002000 OtherFunction\n"):
            with self.subTest(exports=exports), contextlib.redirect_stdout(io.StringIO()), self.assertRaises(ValueError):
                review.verify_imports(imports, exports, target, "writer")

    def test_oversized_outputs_refused_without_unbounded_read(self):
        self.stage()
        self.outputs()
        with patch.object(review, "MAX_OBJECT_BYTES", 1), self.assertRaisesRegex(ValueError, "OVERSIZE"):
            self.verify_linked()
        with self.assertRaisesRegex(ValueError, "DUMP_OVERSIZE"):
            review.dump_target("X" * (review.MAX_DUMP_BYTES + 1), self.destination)

    def test_symlinked_parent_source_marker_and_staging_entries_are_refused(self):
        alias = self.root / "alias"
        try:
            alias.symlink_to(self.root, target_is_directory=True)
        except OSError as error:
            self.skipTest("symlink creation unavailable: " + str(error))
        with self.assertRaisesRegex(ValueError, "REPARSE"):
            review.validate_destination(alias / "staging")
        self.stage()
        outside = self.root / "outside"
        outside.write_bytes(b"must survive")
        path = self.destination / "readonly" / "a750p0_matrix.hpp"
        path.unlink()
        path.symlink_to(outside)
        with self.assertRaisesRegex(ValueError, "REPARSE"):
            review.verify_copy(self.destination, self.inputs, self.owner, require_linked=False)
        with self.assertRaisesRegex(ValueError, "REPARSE"):
            review.cleanup_copy(self.destination, self.owner)
        self.assertEqual(outside.read_bytes(), b"must survive")
        path.unlink()
        path.write_bytes(self.inputs["a750p0_matrix.hpp"])
        marker = self.destination / "owner.json"
        outside.write_bytes(marker.read_bytes())
        marker.unlink()
        marker.symlink_to(outside)
        with self.assertRaises(ValueError):
            review.cleanup_copy(self.destination, self.owner)
        self.assertTrue(self.destination.exists())

    def test_windows_reparse_attributes_are_checked_without_symlinks(self):
        info = types.SimpleNamespace(st_mode=stat_mode_regular(), st_file_attributes=0x400)
        with patch.object(Path, "lstat", return_value=info), self.assertRaisesRegex(ValueError, "REPARSE"):
            review.no_reparse(self.destination)

    def test_cleanup_requires_same_run_receipt_and_removes_only_owned_stage(self):
        self.stage()
        outside = self.root / "untouched"
        outside.write_bytes(b"keep")
        with self.assertRaisesRegex(ValueError, "MISMATCH"):
            review.cleanup_copy(self.destination, {**self.owner, "GITHUB_RUN_ATTEMPT": "2"})
        receipt = (self.destination / "review.json").read_bytes()
        (self.destination / "review.json").unlink()
        with self.assertRaisesRegex(ValueError, "UNREADABLE"):
            review.cleanup_copy(self.destination, self.owner)
        (self.destination / "review.json").write_bytes(receipt)
        (self.destination / "unexpected-compiler-output.tmp").write_bytes(b"still owned")
        review.cleanup_copy(self.destination, self.owner)
        self.assertFalse(self.destination.exists())
        self.assertEqual(outside.read_bytes(), b"keep")
        review.cleanup_copy(self.destination, self.owner)

    def test_cleanup_cli_removes_owned_stage_even_after_checkout_pin_failure(self):
        self.stage()
        with patch("sys.argv", ["v4-review", "cleanup"]), \
                patch.object(review, "hosted_owner", return_value=self.owner), \
                patch.object(review, "hosted_destination", return_value=self.destination), \
                patch.object(review, "verify_inputs", side_effect=ValueError("source pin changed")), \
                self.assertRaisesRegex(ValueError, "source pin changed"):
            review.main()
        self.assertFalse(self.destination.exists())

    def test_rejected_import_evidence_is_printed_before_cleanup(self):
        self.stage()
        self.outputs()
        imports_path = self.destination / review.output_names("writer")[2]
        rejected = imports_path.read_text().replace("FwpmFilterAdd0", "UnrelatedFunction")
        imports_path.write_text(rejected)
        with contextlib.redirect_stdout(io.StringIO()) as output, self.assertRaisesRegex(ValueError, "REQUIRED_IMPORT_MISSING"):
            review.verify_copy(self.destination, self.inputs, self.owner, require_linked=True)
        self.assertIn(rejected.replace("\r\n", "\n"), output.getvalue().replace("\r\n", "\n"))
        review.cleanup_copy(self.destination, self.owner)
        self.assertFalse(self.destination.exists())


def stat_mode_regular():
    return 0o100644


if __name__ == "__main__":
    unittest.main()

"""Fabricated binary/tempfile checks only. No native image or platform API runs."""
from __future__ import annotations

import contextlib
import copy
import io
import json
from pathlib import Path
import re
import struct
import tempfile
import unittest
from unittest.mock import patch

import a750p0_tcp_tuple_compile_review as review
from test_a750p0_diagnostic_coff_review import coff
from test_a750p0_diagnostic_v4_stack_review import fixture as stack_fixture
from test_a750p0_diagnostic_v4_compile_review import fabricated_pe
from test_a750p0_v3_link_review import fabricated_exports

NAMES = {
    "main": "wmain", "pipeline": "??$RunThreePhases@VTcpTupleBackend@Fake@@",
    "preflight": "?Preflight@TcpTupleBackend@Fake@@", "endpoint": "?ObserveEndpoint@TcpTupleBackend@Fake@@",
    "phase": "?RunPhase@TcpTupleBackend@Fake@@", "recovery": "?ObserveRecovery@TcpTupleBackend@Fake@@",
    "events": "?ObserveEvents@TcpTupleBackend@Fake@@", "worker": "?TcpTupleWorker@Fake@@",
    "native_run": "??$Run@UTcpTuplePayload@Fake@@", "verify_image": "?VerifyImage@native@p0@cng@@Fake@@",
    "own_image": "?OwnExe@native@p0@cng@@Fake@@",
}
EDGES = {
    "main": ("pipeline", "events", "worker"),
    "pipeline": ("preflight", "phase", "recovery"), "preflight": ("endpoint",),
    "endpoint": ("native_run",), "phase": ("native_run",), "recovery": ("native_run",),
    "events": ("native_run",), "native_run": ("verify_image",), "verify_image": ("own_image",),
    "worker": ("own_image",),
}
# Named CRT rows preserved from hosted CI run 13541954020581's target Probe dump.
# The hexadecimal values are import-name hints; ordinal-only rows remain banned.
HOSTED_CRT_RUNTIME_IMPORTS = """    api-ms-win-crt-runtime-l1-1-0.dll
             14000B260 Import Address Table
             14000D370 Import Name Table
                     0 time date stamp
                     0 Index of first forwarder reference
                          3D _register_thread_local_exe_atexit_callback
                          34 _initialize_onexit_table
                          3C _register_onexit_function
                          1E _crt_atexit
"""


def compiled_fixture(frames=None, edges=None, names=None):
    return stack_fixture(frames, EDGES if edges is None else edges, NAMES if names is None else names)[0]


def portable_fixture_object(frame=32):
    return stack_fixture({"fixture_main": frame}, {}, {"fixture_main": "main"})[0]


def imports(target, kind, extra=(), dll=None):
    if kind == "writer":
        groups = {"KERNEL32.dll": set(), "FWPUCLNT.dll": set(),
                  "WS2_32.dll": set(), "IPHLPAPI.dll": {"GetExtendedTcpTable"}}
        for name in review.REQUIRED_TCP_TUPLE_WRITER_IMPORTS - {"GetExtendedTcpTable"}:
            dll_name = "FWPUCLNT.dll" if name.startswith("Fwpm") else "WS2_32.dll" if name.startswith("WSA") else "KERNEL32.dll"
            groups[dll_name].add(name)
    elif kind == "probe":
        groups = {"KERNEL32.dll": {"GetStdHandle"}, "WS2_32.dll": set(review.REQUIRED_PROBE_IMPORTS)}
    else:
        groups = {"KERNEL32.dll": {"GetStdHandle", "WriteFile"}}
    if extra:
        groups.setdefault(dll or "KERNEL32.dll", set()).update(extra)
    return (f"Dump of file {target}\n\n  Section contains the following imports:\n\n" +
            "".join(f"    {name}\n" + "".join(f"        {i:X} {symbol}\n" for i, symbol in enumerate(sorted(symbols)))
                    for name, symbols in groups.items()))


class TcpTupleCompileReviewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inputs = review.verify_inputs()

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="cng-tcp-tuple-review-pure-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.destination = self.root / review.STAGING_NAME
        self.owner = {"GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "1", "GITHUB_JOB": review.JOB_NAME}

    def stage(self):
        return review.stage_copy(self.destination, self.inputs, self.owner)

    def outputs(self):
        for executable, kind in review.EXECUTABLES.items():
            obj, _, imp = review.output_names(executable)
            (self.destination / obj).write_bytes(compiled_fixture() if kind == "writer" else portable_fixture_object() if kind == "fixture" else coff())
            (self.destination / executable).write_bytes(fabricated_pe())
            (self.destination / imp).write_text(imports(self.destination / executable, kind), encoding="utf-8")
        (self.destination / review.WINSOCK_EXPORTS).write_text(fabricated_exports(), encoding="utf-8")

    def verify(self):
        with contextlib.redirect_stdout(io.StringIO()) as captured:
            review.verify_copy(self.destination, self.inputs, self.owner, require_outputs=True)
        return captured.getvalue()

    def test_exact_source_set_is_recursive_and_legacy_pins_are_unchanged(self):
        self.assertEqual(set(self.inputs), review.SOURCE_FILES)
        self.assertEqual(len(self.inputs), 23)
        self.assertEqual(len(review.FIXTURES), 4)
        for name, identity in review.v4.SOURCE_MANIFEST.items():
            self.assertEqual(identity, {"sha256": review.digest(self.inputs[name]), "bytes": len(self.inputs[name])})
        self.assertFalse((review.ROOT / review.BINDINGS).exists())

    def test_extra_missing_or_zero_source_is_rejected(self):
        for inputs in ({**self.inputs, "extra.hpp": b"x"},
                       {k: v for k, v in self.inputs.items() if k != review.PROBE},
                       {**self.inputs, review.PROBE: b""}):
            with self.subTest(keys=set(inputs)), self.assertRaisesRegex(ValueError, "SOURCE_SET"):
                review.validate_inputs(inputs)

    def test_legacy_edit_cannot_be_accepted_as_dynamic_new_source(self):
        name = review.v4.CANDIDATE
        with self.assertRaisesRegex(ValueError, "LEGACY_SOURCE_CHANGED"):
            review.validate_inputs({**self.inputs, name: self.inputs[name] + b"// changed\n"})

    def test_new_source_include_outside_closed_set_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "INCLUDE_OUTSIDE"):
            review.validate_inputs({**self.inputs, review.PROBE: self.inputs[review.PROBE] + b'#include "outside.hpp"\n'})

    def test_removed_dependency_cannot_leave_an_unreviewed_orphan(self):
        name = "a750p0_tcp_tuple_evidence_v1_test.cpp"
        raw = self.inputs[name]
        dependencies = review.include_dependencies(name, raw)
        self.assertTrue(dependencies)
        # Root fixture includes are meaningful even when the header is also
        # reachable from the executable; adding an orphan is checked separately.
        with patch.object(review, "ROOTS", review.ROOTS - {name}), self.assertRaisesRegex(ValueError, "CLOSURE"):
            review.validate_inputs(self.inputs)

    def test_local_include_path_and_bindings_escape_are_rejected(self):
        for encoded in (b'"../../secret.hpp"', b'"C:/secret.hpp"', b'"a\\b.hpp"', b'"\xff.hpp"'):
            with self.subTest(encoded=encoded), self.assertRaises(ValueError):
                review.include_dependencies("x.cpp", b"#include " + encoded + b"\n")
        with self.assertRaisesRegex(ValueError, "BINDINGS_INCLUDE"):
            review.include_dependencies(review.PROBE, b'#include "../a750p0_diagnostic_guest_bindings.hpp"\n')

    def test_prepare_records_exact_bytes_without_transforming_sources(self):
        receipt = self.stage()
        self.assertEqual(receipt["sources"], review.manifest(self.inputs))
        self.assertEqual(receipt["source_manifest_sha256"], review.digest(review.canonical(review.manifest(self.inputs))))
        self.assertEqual(receipt["source_transformations"], 0)
        self.assertFalse(receipt["readonly_binding_header_present"])
        for flag in ("writer_executed", "probe_executed", "guest_accessed", "production_authorized", "runtime_activation_authorized", "binary_upload_authorized"):
            self.assertFalse(receipt[flag])
        self.assertFalse((self.destination / "readonly" / review.BINDINGS).exists())
        self.assertEqual((self.destination / "writer" / review.BINDINGS).read_bytes(), review.FIXTURE_BINDINGS)
        review.verify_copy(self.destination, self.inputs, self.owner, require_outputs=False)

    def test_prepare_does_not_replace_existing_directory(self):
        self.stage()
        with self.assertRaises(FileExistsError):
            self.stage()

    def test_readonly_binding_header_is_an_unexpected_file(self):
        self.stage()
        (self.destination / "readonly" / review.BINDINGS).write_bytes(review.FIXTURE_BINDINGS)
        with self.assertRaisesRegex(ValueError, "FILE_SET"):
            review.verify_copy(self.destination, self.inputs, self.owner, require_outputs=False)

    def test_staged_source_edit_is_rejected(self):
        self.stage()
        (self.destination / "writer" / review.PROBE).write_bytes(b"// changed\n")
        with self.assertRaisesRegex(ValueError, "STAGED_SOURCE_CHANGED"):
            review.verify_copy(self.destination, self.inputs, self.owner, require_outputs=False)

    def test_wrong_owner_and_receipt_are_rejected(self):
        self.stage()
        for owner in ({**self.owner, "GITHUB_RUN_ID": "124"}, {**self.owner, "GITHUB_RUN_ATTEMPT": "2"}):
            with self.subTest(owner=owner), self.assertRaisesRegex(ValueError, "IDENTITY_MISMATCH"):
                review.require_owner(self.destination, self.inputs, owner)
        receipt = json.loads((self.destination / "review.json").read_bytes())
        receipt["writer_executed"] = True
        (self.destination / "review.json").write_bytes(review.canonical(receipt))
        with self.assertRaisesRegex(ValueError, "IDENTITY_MISMATCH"):
            review.cleanup_copy(self.destination, self.inputs, self.owner)
        self.assertTrue(self.destination.exists())

    def test_duplicate_owner_or_receipt_json_keys_are_rejected(self):
        self.stage()
        for name, key, value in (("owner.json", "GITHUB_RUN_ID", "123"), ("review.json", "writer_executed", False)):
            path = self.destination / name
            original = path.read_bytes()
            prefix = ("{" + json.dumps(key) + ":" + json.dumps(value) + ",").encode()
            path.write_bytes(prefix + original[1:])
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "OWNER_UNREADABLE"):
                review.require_owner(self.destination, self.inputs, self.owner)
            path.write_bytes(original)

    def test_cleanup_removes_only_owned_tree_even_after_partial_compile(self):
        self.stage()
        other = self.root / "unrelated.txt"
        other.write_text("preserve")
        (self.destination / "partial.obj").write_bytes(b"partial")
        review.cleanup_copy(self.destination, self.inputs, self.owner)
        self.assertFalse(self.destination.exists())
        self.assertEqual(other.read_text(), "preserve")
        review.cleanup_copy(self.destination, self.inputs, self.owner)

    def test_reparse_sources_and_owned_child_refuse_review_and_cleanup(self):
        self.stage()
        target = self.root / "external.txt"
        target.write_text("external")
        link = self.destination / "escape-link"
        try:
            link.symlink_to(target)
        except OSError:
            self.skipTest("symlink unavailable")
        with self.assertRaisesRegex(ValueError, "REPARSE"):
            review.verify_copy(self.destination, self.inputs, self.owner, require_outputs=False)
        with self.assertRaisesRegex(ValueError, "REPARSE"):
            review.cleanup_copy(self.destination, self.inputs, self.owner)
        self.assertEqual(target.read_text(), "external")

    def test_host_context_requires_exact_windows_hosted_run(self):
        env = {"GITHUB_ACTIONS": "true", "RUNNER_OS": "Windows", "RUNNER_ENVIRONMENT": "github-hosted", "RUNNER_TEMP": str(self.root), **self.owner}
        self.assertEqual(review.hosted_context(env, "nt"), (self.destination, self.owner))
        for changed, platform in ((env, "posix"), ({**env, "GITHUB_ACTIONS": "false"}, "nt"),
                                  ({**env, "RUNNER_ENVIRONMENT": "self-hosted"}, "nt"),
                                  ({**env, "RUNNER_TEMP": ""}, "nt"), ({**env, "RUNNER_TEMP": "relative"}, "nt"),
                                  ({**env, "RUNNER_TEMP": str(review.ROOT.parent)}, "nt")):
            with self.subTest(changed=changed, platform=platform), self.assertRaises(ValueError):
                review.hosted_context(changed, platform)

    def test_owner_requires_exact_job_and_positive_ascii_identifiers(self):
        for owner in ({**self.owner, "GITHUB_JOB": "other"}, {**self.owner, "GITHUB_RUN_ID": "١٢٣"},
                      {**self.owner, "GITHUB_RUN_ATTEMPT": "0"}, {**self.owner, "extra": "x"},
                      {**self.owner, "GITHUB_RUN_ID": 123}):
            with self.subTest(owner=owner), self.assertRaises(ValueError):
                review.validate_owner(owner)

    def test_output_names_are_fixed(self):
        for name in ("other.exe", "../writer.exe", "tcp-tuple-probe-fixture.EXE"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                review.output_names(name)

    def test_all_fabricated_outputs_pass_without_running_any_image(self):
        self.stage(); self.outputs()
        output = self.verify()
        self.assertEqual(output.count("TCP_TUPLE_COMPILED_IDENTITY="), 8)
        self.assertIn("TCP_TUPLE_COMPILED_STACK_REVIEW=", output)
        self.assertIn("TCP_TUPLE_WRITER_AND_PROBES_EXECUTED=False", output)

    def test_review_requires_exact_output_set_before_inspection(self):
        self.stage(); self.outputs()
        (self.destination / "unreviewed.exe").write_bytes(fabricated_pe())
        with self.assertRaisesRegex(ValueError, "FILE_SET"):
            self.verify()

    def test_rejected_tcp_tuple_import_dump_is_retained_before_cleanup(self):
        self.stage(); self.outputs()
        name = "CNG-A750P0-TcpTuple-Diagnostic-V1.exe"
        path = self.destination / review.output_names(name)[2]
        path.write_text(imports(self.destination / name, "writer", {"AuditSetSystemPolicy"}), encoding="utf-8")
        captured = io.StringIO()
        with contextlib.redirect_stdout(captured), self.assertRaisesRegex(ValueError, "FORBIDDEN_IMPORT"):
            review.verify_copy(self.destination, self.inputs, self.owner, require_outputs=True)
        self.assertIn("TCP_TUPLE_IMPORT_DUMP_BEGIN=" + name, captured.getvalue())
        self.assertIn("AuditSetSystemPolicy", captured.getvalue())
        self.assertIn("TCP_TUPLE_IMPORT_DUMP_END=" + name, captured.getvalue())

    def test_import_dump_must_match_full_fixed_output_path(self):
        target = self.root / "tcp-tuple-probe-fixture.exe"
        text = imports(self.root / "other" / target.name, "fixture")
        with self.assertRaisesRegex(ValueError, "EXACT_OUTPUT_PATH"):
            review.verify_imports(text, fabricated_exports(), target, "fixture", coff())

    def test_writer_import_policy_still_rejects_network_audit_and_service_mutation(self):
        target = self.root / "CNG-A750P0-TcpTuple-Diagnostic-V1.exe"
        for name in ("FwpmEngineSetOption0", "AuditSetSystemPolicy", "RegSetValueExW", "ShellExecuteW", "WinHttpSendRequest", "StartServiceW"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                review.verify_imports(imports(target, "writer", {name}), fabricated_exports(), target, "writer", compiled_fixture())

    def test_tcp_tcp_tuple_writer_does_not_require_a_udp_table_import(self):
        target = self.root / "CNG-A750P0-TcpTuple-Diagnostic-V1.exe"
        self.assertNotIn("GetExtendedUdpTable", review.REQUIRED_TCP_TUPLE_WRITER_IMPORTS)
        self.assertIn("GetExtendedUdpTable", review.linked.REQUIRED_IMPORTS)
        text = imports(target, "writer")
        self.assertNotIn("GetExtendedUdpTable", text)
        review.verify_imports(text, fabricated_exports(), target, "writer", compiled_fixture())

    def test_tcp_tcp_tuple_writer_still_requires_each_remaining_import(self):
        target = self.root / "CNG-A750P0-TcpTuple-Diagnostic-V1.exe"
        for name in review.REQUIRED_TCP_TUPLE_WRITER_IMPORTS:
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "WRITER_REQUIRED_IMPORT_MISSING"):
                text = imports(target, "writer").replace(" " + name + "\n", " wrongname\n")
                review.verify_imports(text, fabricated_exports(), target, "writer", compiled_fixture())

    def test_tcp_tuple_writer_required_imports_must_come_from_the_correct_dll(self):
        target = self.root / "CNG-A750P0-TcpTuple-Diagnostic-V1.exe"
        for dll in ("FWPUCLNT.dll", "IPHLPAPI.dll", "WS2_32.dll"):
            with self.subTest(dll=dll), self.assertRaisesRegex(ValueError, "WRONG_DLL"):
                review.verify_imports(imports(target, "writer").replace(dll, "KERNEL32.dll"), fabricated_exports(), target, "writer", compiled_fixture())

    def test_tcp_tuple_writer_ordinals_require_same_dump_and_unique_ws2_export(self):
        target = self.root / "CNG-A750P0-TcpTuple-Diagnostic-V1.exe"
        text = imports(target, "writer")
        for invalid in (text + "    KERNEL32.dll\n        Ordinal 1\n",
                        text + "    WS2_32.dll\n        Ordinal 65535\n",
                        text + "    WS2_32.dll\n        Ordinal nonsense\n"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                review.verify_imports(invalid, fabricated_exports(), target, "writer", compiled_fixture())

    def test_pure_fixture_cannot_reference_real_process_network_table_or_wait_apis(self):
        for name in ("WSAStartup", "connect", "GetExtendedTcpTable", "Sleep", "WaitForSingleObject", "CreateEventW", "OpenProcess", "FwpmEngineOpen0"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                review.verify_fixture_object(coff([{"name": "__imp_" + name}]))

    def test_pure_fixture_imports_reject_waits_and_network_dlls(self):
        target = self.root / "tcp-tuple-probe-fixture.exe"
        for name, dll in (("Sleep", "KERNEL32.dll"), ("WaitForSingleObject", "KERNEL32.dll"), ("connect", "WS2_32.dll")):
            with self.subTest(name=name), self.assertRaises(ValueError):
                review.verify_imports(imports(target, "fixture", {name}, dll), fabricated_exports(), target, "fixture", coff())

    def test_pure_fixture_allows_link_added_terminate_only_after_application_coff_screen(self):
        target = self.root / "tcp-tuple-probe-fixture.exe"
        review.verify_imports(imports(target, "fixture", {"TerminateProcess"}), fabricated_exports(), target, "fixture", coff())
        with self.assertRaises(ValueError):
            review.verify_imports(imports(target, "fixture", {"TerminateProcess"}), fabricated_exports(), target, "fixture", coff([{"name": "__imp_TerminateProcess"}]))

    def test_named_hosted_crt_registration_imports_pass_after_object_review(self):
        for executable, kind in review.EXECUTABLES.items():
            if kind not in {"probe", "fixture"}:
                continue
            target, raw = self.root / executable, coff()
            captured = io.StringIO()
            with self.subTest(executable=executable), contextlib.redirect_stdout(captured):
                review.verify_imports(imports(target, kind) + HOSTED_CRT_RUNTIME_IMPORTS,
                                      fabricated_exports(), target, kind, raw)
            records = [json.loads(line.split("=", 1)[1]) for line in captured.getvalue().splitlines()]
            self.assertEqual({row["symbol"] for row in records},
                             {"_register_onexit_function", "_register_thread_local_exe_atexit_callback"})
            self.assertTrue(all(row == {"kind": kind, "target": str(target),
                "dll": "api-ms-win-crt-runtime-l1-1-0.dll", "symbol": row["symbol"],
                "application_object_sha256": review.digest(raw)} for row in records))

    def test_crt_registration_exception_requires_one_exact_runtime_module_origin(self):
        for kind, executable in (("probe", "CNG-TcpTupleProbe-Diagnostic-V1-Target.exe"),
                                 ("fixture", "tcp-tuple-probe-fixture.exe")):
            target = self.root / executable
            for symbol in ("_register_onexit_function", "_register_thread_local_exe_atexit_callback"):
                for dll in ("KERNEL32.dll", "ucrtbase.dll", "api-ms-win-crt-stdio-l1-1-0.dll"):
                    wrong = imports(target, kind, {symbol}, dll)
                    mixed = wrong + HOSTED_CRT_RUNTIME_IMPORTS
                    for text in (wrong, mixed):
                        with self.subTest(kind=kind, symbol=symbol, dll=dll, mixed=text == mixed), self.assertRaisesRegex(ValueError, "FORBIDDEN_IMPORT"):
                            review.verify_imports(text, fabricated_exports(), target, kind, coff())

    def test_crt_registration_exception_rejects_ordinal_or_altered_names(self):
        for kind, executable in (("probe", "CNG-TcpTupleProbe-Diagnostic-V1-Target.exe"),
                                 ("fixture", "tcp-tuple-probe-fixture.exe")):
            target = self.root / executable
            for symbol in ("_register_onexit_function", "_register_thread_local_exe_atexit_callback"):
                for spelling in (symbol.upper(), "_" + symbol, "__imp_" + symbol, symbol + "_other"):
                    with self.subTest(kind=kind, spelling=spelling), self.assertRaisesRegex(ValueError, "FORBIDDEN_IMPORT"):
                        review.verify_imports(imports(target, kind, {spelling}, review.CRT_REGISTRATION_DLL),
                                              fabricated_exports(), target, kind, coff())
            for ordinal in ("Ordinal 60", "Ordinal 61", "ordinal nonsense"):
                text = imports(target, kind) + "    " + review.CRT_REGISTRATION_DLL + "\n        " + ordinal + "\n"
                with self.subTest(kind=kind, ordinal=ordinal), self.assertRaisesRegex(ValueError, "ORDINAL_IMPORT"):
                    review.verify_imports(text, fabricated_exports(), target, kind, coff())

    def test_crt_registration_imports_never_exempt_application_object_symbols(self):
        for kind, executable in (("probe", "CNG-TcpTupleProbe-Diagnostic-V1-Target.exe"),
                                 ("fixture", "tcp-tuple-probe-fixture.exe")):
            target = self.root / executable
            text = imports(target, kind) + HOSTED_CRT_RUNTIME_IMPORTS
            for symbol in ("_register_onexit_function", "_register_thread_local_exe_atexit_callback"):
                for spelling in (symbol, "__imp_" + symbol, "__imp_" + symbol + "@8"):
                    for section in (0, 1):
                        captured = io.StringIO()
                        with self.subTest(kind=kind, spelling=spelling, section=section), contextlib.redirect_stdout(captured), self.assertRaisesRegex(ValueError, "COFF_FORBIDDEN_SYMBOL"):
                            review.verify_imports(text, fabricated_exports(), target, kind,
                                                  coff([{"name": spelling, "section": section}]))
                        self.assertNotIn("TCP_TUPLE_LINK_ADDED_CRT_IMPORT=", captured.getvalue())
            for raw in (coff()[:-1], b"MZ" + coff(), b"\x00\x00\xff\xff" + coff()):
                with self.subTest(kind=kind, malformed=raw[:4]), self.assertRaises(ValueError):
                    review.verify_imports(text, fabricated_exports(), target, kind, raw)

    def test_valid_crt_registration_imports_do_not_hide_forbidden_apis(self):
        for kind, executable in (("probe", "CNG-TcpTupleProbe-Diagnostic-V1-Target.exe"),
                                 ("fixture", "tcp-tuple-probe-fixture.exe")):
            target = self.root / executable
            for api in ("AuditSetSystemPolicy", "FwpmEngineOpen0", "RegSetValueExW", "RegisterWaitForSingleObject",
                        "CreateProcessW", "WriteProcessMemory", "WinHttpSendRequest"):
                with self.subTest(kind=kind, api=api), self.assertRaisesRegex(ValueError, "FORBIDDEN_IMPORT"):
                    review.verify_imports(imports(target, kind, {api}) + HOSTED_CRT_RUNTIME_IMPORTS,
                                          fabricated_exports(), target, kind, coff())
        target = self.root / "tcp-tuple-probe-fixture.exe"
        for api in ("Sleep", "WaitForSingleObject", "socket", "connect"):
            with self.subTest(api=api), self.assertRaisesRegex(ValueError, "FIXTURE_REAL_API_IMPORT"):
                review.verify_imports(imports(target, "fixture", {api}) + HOSTED_CRT_RUNTIME_IMPORTS,
                                      fabricated_exports(), target, "fixture", coff())

    def test_probe_imports_require_real_getsockname_and_correct_dll(self):
        target = self.root / "CNG-TcpTupleProbe-Diagnostic-V1-Target.exe"
        review.verify_imports(imports(target, "probe"), fabricated_exports(), target, "probe", coff())
        for broken in (imports(target, "probe").replace(" getsockname", " wrongname"),
                       imports(target, "probe").replace("WS2_32.dll", "KERNEL32.dll")):
            with self.assertRaises(ValueError):
                review.verify_imports(broken, fabricated_exports(), target, "probe", coff())

    def test_tcp_tuple_stack_covers_new_parent_worker_and_fixed_paths(self):
        result = review.audit_stack(compiled_fixture(), fabricated_pe())
        self.assertEqual(result["pe_stack_reserve_bytes"], 1048576)
        self.assertEqual(result["unmodeled_headroom_bytes"], 131072)
        self.assertEqual(set(result["required_function_frames"]), set(NAMES))
        self.assertIn("preflight_endpoint", result["reviewed_conservative_path_bytes"])
        self.assertEqual(set(result["longest_compiled_chain_bytes"]), {"main", "worker"})
        self.assertFalse(result["runtime_stack_bound_proved"])
        self.assertFalse(result["images_executed"])

    def test_portable_fixture_has_its_own_actual_main_stack_budget(self):
        result = review.audit_fixture_stack(portable_fixture_object(4096), fabricated_pe())
        self.assertEqual(result["maximum_reviewed_compiled_bytes"], 4112)
        self.assertEqual(result["pe_stack_reserve_bytes"], 1048576)
        self.assertFalse(result["images_executed"])

    def test_oversized_portable_fixture_is_rejected_before_execution(self):
        with self.assertRaisesRegex(ValueError, "FIXTURE_COMPILED_CHAIN_BUDGET_EXCEEDED"):
            review.audit_fixture_stack(portable_fixture_object(1000000), fabricated_pe())
        with self.assertRaisesRegex(ValueError, "FIXTURE_MAIN_COMPILED_FRAME_REQUIRED"):
            review.audit_fixture_stack(coff(), fabricated_pe())

    def test_old_v4_symbols_do_not_satisfy_tcp_tuple_requirements(self):
        from test_a750p0_diagnostic_v4_stack_review import fixture
        with self.assertRaisesRegex(ValueError, "REQUIRED_TCP_TUPLE_COMPILED_FRAME"):
            review.audit_stack(fixture()[0], fabricated_pe())

    def test_missing_or_ambiguous_tcp_tuple_frame_is_rejected(self):
        for label in NAMES:
            changed = dict(NAMES)
            changed[label] = "unused_" + label
            with self.subTest(label=label), self.assertRaisesRegex(ValueError, "REQUIRED_TCP_TUPLE_COMPILED_FRAME"):
                review.audit_stack(compiled_fixture(names=changed), fabricated_pe())
        changed = {**NAMES, "second_worker": "?TcpTupleWorker@Other@@"}
        with self.assertRaisesRegex(ValueError, "REQUIRED_TCP_TUPLE_COMPILED_FRAME:worker"):
            review.audit_stack(compiled_fixture(names=changed), fabricated_pe())

    def test_unreachable_new_worker_is_rejected(self):
        for label in ("worker",):
            edges = copy.deepcopy(EDGES)
            edges["main"] = tuple(x for x in edges["main"] if x != label)
            with self.subTest(label=label), self.assertRaisesRegex(ValueError, "NOT_REACHABLE"):
                review.audit_stack(compiled_fixture(edges=edges), fabricated_pe())

    def test_tcp_tuple_overflow_is_rejected_instead_of_increasing_pe_stack(self):
        for label in ("main", "phase", "worker"):
            with self.subTest(label=label), self.assertRaisesRegex(ValueError, "BUDGET_EXCEEDED"):
                review.audit_stack(compiled_fixture({label: 950000}), fabricated_pe())
        raw = bytearray(fabricated_pe()); offset = struct.unpack_from("<I", raw, 60)[0]
        struct.pack_into("<Q", raw, offset + 24 + 72, 2 * 1024 * 1024)
        with self.assertRaisesRegex(ValueError, "ONE_MIB"):
            review.audit_stack(compiled_fixture(), bytes(raw))

    def test_compiled_cycle_is_rejected(self):
        edges = copy.deepcopy(EDGES); edges["own_image"] = ("worker",)
        with self.assertRaisesRegex(ValueError, "RECURSIVE"):
            review.audit_stack(compiled_fixture(edges=edges), fabricated_pe())


    def test_each_image_is_bound_to_its_own_kind_before_policy_dispatch(self):
        for executable, actual in review.EXECUTABLES.items():
            target = self.root / executable
            for wrong in {"probe", "writer", "fixture", "readonly", "application-coff", "unknown"} - {actual}:
                with self.subTest(executable=executable, wrong=wrong), self.assertRaisesRegex(ValueError, "IMPORT_IMAGE_KIND"):
                    review.verify_imports(imports(target, actual), fabricated_exports(), target, wrong, coff())
        with self.assertRaisesRegex(ValueError, "FIXED_IMAGE_NAME"):
            review.verify_imports(imports(self.root / "unreviewed.exe", "writer"), fabricated_exports(), self.root / "unreviewed.exe", "writer", coff())

    def test_probe_requires_all_twelve_tcp_tuple_operations_from_ws2_32(self):
        self.assertEqual(review.REQUIRED_PROBE_IMPORTS, {"bind", "getsockname", "connect", "ioctlsocket", "select", "getsockopt", "send", "recv", "closesocket", "WSAStartup", "WSACleanup", "setsockopt"})
        target = self.root / "CNG-TcpTupleProbe-Diagnostic-V1-Target.exe"
        valid = imports(target, "probe")
        for name in review.REQUIRED_PROBE_IMPORTS:
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "PROBE_REQUIRED_IMPORT_MISSING"):
                review.verify_imports(valid.replace(" " + name + "\n", " unrelated\n"), fabricated_exports(), target, "probe", coff())
            misplaced = valid + "    KERNEL32.dll\n        A " + name + "\n"
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "WRONG_DLL"):
                review.verify_imports(misplaced, fabricated_exports(), target, "probe", coff())

    def test_probe_named_and_actual_export_resolved_bind_getsockname_pass(self):
        target = self.root / "CNG-TcpTupleProbe-Diagnostic-V1-Target.exe"
        text = imports(target, "probe")
        exports = fabricated_exports() + "        2 1 00002000 bind\n        6 2 00003000 getsockname\n"
        for name, ordinal in (("bind", 2), ("getsockname", 6)):
            text = re.sub(r"^\s+[0-9A-Fa-f]+ " + name + r"$", "        Ordinal " + str(ordinal), text, flags=re.MULTILINE)
        review.verify_imports(text, exports, target, "probe", coff())
        for broken in (exports.replace(" bind\n", " unrelated\n"),
                       exports + "        2 3 00004000 another\n", exports.replace("        6 2 00003000 getsockname\n", "")):
            with self.subTest(exports=broken), self.assertRaises(ValueError):
                review.verify_imports(text, broken, target, "probe", coff())
        for broken in (text + "    KERNEL32.dll\n        Ordinal 2\n",
                       text + "    WS2_32.dll\n        Ordinal -2\n",
                       text + "    WS2_32.dll\n        Ordinal nonsense\n"):
            with self.subTest(text=broken), self.assertRaises(ValueError):
                review.verify_imports(broken, exports, target, "probe", coff())

    def test_probe_forbidden_and_misplaced_link_termination_never_pass(self):
        target = self.root / "CNG-TcpTupleProbe-Diagnostic-V1-Target.exe"
        for api in ("FwpmEngineOpen0", "AuditSetSystemPolicy", "RegOpenKeyExW", "CreateProcessW", "CreateRemoteThread", "NtCreateThreadEx", "RtlCreateUserThread"):
            with self.subTest(api=api), self.assertRaisesRegex(ValueError, "FORBIDDEN"):
                review.verify_imports(imports(target, "probe", {api}), fabricated_exports(), target, "probe", coff())
        review.verify_imports(imports(target, "probe", {"TerminateProcess"}), fabricated_exports(), target, "probe", coff())
        for raw, dll in ((coff([{"name": "__imp_TerminateProcess"}]), "KERNEL32.dll"), (coff(), "WS2_32.dll")):
            with self.assertRaises(ValueError):
                review.verify_imports(imports(target, "probe", {"TerminateProcess"}, dll), fabricated_exports(), target, "probe", raw)

    def test_malformed_pe_bigobj_and_truncated_coff_never_reach_probe_exception(self):
        target = self.root / "CNG-TcpTupleProbe-Diagnostic-V1-Target.exe"
        valid = coff()
        malformed = [valid[:-1], b"MZ" + valid, b"\x00\x00\xff\xff" + valid, valid[:19]]
        broken = bytearray(valid); struct.pack_into("<I", broken, 8, 0xffffffff); malformed.append(bytes(broken))
        for raw in malformed:
            with self.subTest(raw=raw[:20]), self.assertRaises(ValueError):
                review.verify_imports(imports(target, "probe", {"TerminateProcess"}), fabricated_exports(), target, "probe", raw)

    def test_staged_frozen_dependency_and_generated_bindings_mutations_are_rejected(self):
        self.stage()
        for name in ("writer/" + review.BINDINGS, "writer/" + review.v4.CANDIDATE, "readonly/" + review.PROBE):
            path = self.destination / name
            original = path.read_bytes(); path.write_bytes(bytes([original[0] ^ 1]) + original[1:])
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "STAGED_SOURCE_CHANGED"):
                review.verify_copy(self.destination, self.inputs, self.owner, require_outputs=False)
            path.write_bytes(original)

    def test_production_include_closure_is_checked_independently_of_fixture_roots(self):
        raw = self.inputs[review.CANDIDATE]
        include = b'#include "../a750p0_tcp_tuple_experiment_v1.hpp"'
        self.assertIn(include, raw)
        with self.assertRaisesRegex(ValueError, "PRODUCTION_RECURSIVE_INCLUDE_CLOSURE"):
            review.validate_inputs({**self.inputs, review.CANDIDATE: raw.replace(include, b"// removed production dependency")})

    def test_application_coff_and_pe_both_deny_remote_memory_injection(self):
        target = self.root / "CNG-TcpTupleProbe-Diagnostic-V1-Target.exe"
        for name in ("WriteProcessMemory", "VirtualAllocEx", "SetThreadContext", "QueueUserAPC", "NtMapViewOfSection"):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "APPLICATION_COFF_INJECTION"):
                review.verify_application_object(coff([{"name": "__imp_" + name}]))
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "FORBIDDEN_IMPORT"):
                review.verify_imports(imports(target, "probe", {name}), fabricated_exports(), target, "probe", coff())

    def test_hosted_job_preserves_static_before_fixture_execution_and_exact_sources(self):
        workflow = (review.ROOT.parent / ".github/workflows/cng-v314-a750p0-candidate-source-contract.yml").read_text()
        job = workflow.split("  " + review.JOB_NAME + ":", 1)[1].split("\n\n  ", 1)[0]
        self.assertIn("needs: static-contracts-and-approval-guard", job)
        self.assertNotIn("upload-artifact", job)
        self.assertNotIn("/STACK:", job.upper())
        self.assertNotIn("CNG-WfpLab-A750P0-Address-Diagnostic-V1.cpp", job)
        self.assertEqual(job.count(review.CANDIDATE.rsplit("/", 1)[-1]), 2)
        self.assertIn("/W4 /WX /O2 /MD /EHsc /permissive- /std:c++17", job)
        self.assertIn("/DCNG_TCP_TUPLE_DIAGNOSTIC_NONTARGET", job)
        self.assertIn("a750p0_tcp_tuple_compile_review.py verify", job)
        self.assertIn("if: always()", job)
        self.assertIn("a750p0_tcp_tuple_compile_review.py cleanup", job)
        self.assertIn("test_a750p0_tcp_tuple_guest.ps1", job)
        self.assertIn("& powershell.exe", job)
        self.assertIn("& pwsh", job)
        names = re.search(r"foreach \(\$name in @\(([^\n]+)\)\)", job).group(1)
        self.assertEqual(set(re.findall(r"'([^']+)'", names)), set(review.FIXTURES))
        self.assertLess(job.index("a750p0_tcp_tuple_compile_review.py verify"), job.index("& (Join-Path $stage $name)"))
        self.assertNotIn("CNG-A750P0-TcpTuple-Diagnostic-V1.exe'", names)


if __name__ == "__main__":
    unittest.main()

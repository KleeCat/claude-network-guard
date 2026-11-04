"""Fabricated binaries and owned temporary files only; no native build or run."""
import contextlib
import io
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

import a750p0_committed_parent_death_compile_review as review
from test_a750p0_diagnostic_coff_review import coff, changed, section_aux
from test_a750p0_diagnostic_v4_compile_review import fabricated_pe
from test_a750p0_diagnostic_v4_stack_review import fixture as stack_fixture, pe
from test_a750p0_v3_link_review import fabricated_exports


NAMES = {
    "main": "wmain", "worker": "?ParentDeathWorker@Fake@@",
    "outer_role": "?ParentDeathOuterRole@Fake@@",
    "outer_run": "??$RunOuter@UParentDeathPayload@Fake@@UParentDeathReaderCall@Fake@@@windows@committed_parent_death_v1@p0@cng@@",
    "parent_role": "?ParentDeathParentRole@Fake@@",
    "parent_dispatch": "??$DispatchParent@UParentDeathPayload@Fake@@UParentDeathReaderCall@Fake@@@windows@committed_parent_death_v1@p0@cng@@",
    "parent_run": "??$RunParent@UParentDeathPayload@Fake@@UParentDeathReaderCall@Fake@@@windows@committed_parent_death_v1@p0@cng@@",
    "reader_call": "??RParentDeathReaderCall@Fake@@",
    "observe": "?ObserveParentDeath@Fake@@",
    "reader_run": "??$RunObserved@UParentDeathPayload@Fake@@UParentDeathObserverHook@Fake@@@windows@committed_worker_exit_v1@p0@cng@@",
    "control_snapshot": "?CopyParentDeathControl@windows@committed_parent_death_v1@p0@cng@@Fake@@",
    "printer": "?PrintParentDeath@Fake@@",
    "sentinel_spawn": "?SpawnSentinel@Sentinel@windows@committed_parent_death_v1@p0@cng@@Fake@@",
    "sentinel_dispatch": "?DispatchSentinel@windows@committed_parent_death_v1@p0@cng@@Fake@@",
    "verify_image": "?VerifyImage@native@p0@cng@@Fake@@",
    "own_image": "?OwnExe@native@p0@cng@@Fake@@",
    "sentinel_spawn_role": "??$SpawnNewRole@VSentinelCallback@Fake@@@windows@committed_parent_death_v1@p0@cng@@",
    "parent_spawn_role": "??$SpawnNewRole@VParentCallback@Fake@@@windows@committed_parent_death_v1@p0@cng@@",
}
EDGES = {
    "main": ("outer_role", "parent_role", "worker", "sentinel_dispatch", "printer"),
    "outer_role": ("outer_run",),
    "outer_run": ("reader_call", "control_snapshot", "sentinel_spawn", "parent_spawn_role"),
    "parent_role": ("parent_dispatch",), "parent_dispatch": ("parent_run",),
    "parent_run": ("reader_call", "verify_image"), "reader_call": ("observe",),
    "observe": ("reader_run",), "reader_run": ("verify_image",), "verify_image": ("own_image",),
    "sentinel_spawn": ("sentinel_spawn_role",), "sentinel_spawn_role": ("verify_image",),
    "parent_spawn_role": ("verify_image",), "sentinel_dispatch": ("verify_image",),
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


class CommittedParentDeathCompileReviewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inputs = review.verify_inputs()

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="cng-committed-parent-death-static-tests-")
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

    def rejected_writer_context(self, raw):
        with contextlib.redirect_stdout(io.StringIO()) as output, self.assertRaises(ValueError) as rejected:
            review.verify_writer_object_with_diagnostics(raw)
        line = output.getvalue()
        self.assertLessEqual(len(line.encode("utf-8")), review.WRITER_REJECTION_MAX_BYTES)
        self.assertTrue(line.startswith(review.WRITER_REJECTION_PREFIX))
        return rejected.exception, json.loads(line[len(review.WRITER_REJECTION_PREFIX):])

    def test_rejected_writer_context_keeps_an_unreferenced_primary_forbidden(self):
        raw = coff([{"name": "__WSAFDIsSet"}])
        error, context = self.rejected_writer_context(raw)
        self.assertIn("FORBIDDEN_SYMBOL:__WSAFDIsSet", str(error))
        self.assertIs(context["diagnostic_only"], True)
        self.assertIs(context["acceptance_policy_changed"], False)
        self.assertIs(context["general_reachability_proved"], False)
        self.assertIs(context["images_executed"], False)
        self.assertIs(context["wmain_local_graph_available"], False)
        self.assertEqual(context["forbidden_primary_count"], 1)
        row = context["forbidden_symbols"][0]
        self.assertEqual((row["index"], row["name"], row["value"], row["section"], row["type"], row["storage"]),
                         (0, "__WSAFDIsSet", 0, 0, 0, 2))
        self.assertEqual(row["incoming_relocation_count"], 0)
        self.assertEqual(row["incoming_relocation_samples"], [])

    def test_rejected_writer_context_reports_a_live_function_relocation(self):
        raw = coff([{"name": "wmain", "section": 1, "type": 0x20}, {"name": "__WSAFDIsSet"}],
                   data=b"\xe8\0\0\0\0\xc3", relocations=((1, 1, 4),))
        _, context = self.rejected_writer_context(raw)
        self.assertIs(context["wmain_local_graph_available"], True)
        row = context["forbidden_symbols"][0]
        self.assertEqual(row["incoming_relocation_count"], 1)
        sample = row["incoming_relocation_samples"][0]
        self.assertEqual((sample["source_section"], sample["source_section_name"], sample["offset"], sample["type"]),
                         (1, ".text", 1, 4))
        self.assertEqual(sample["source_section_flags"], 0x60500020)
        self.assertEqual(sample["nearest_defined_function_aliases"], ["wmain"])
        self.assertIs(sample["source_in_wmain_local_code_graph"], True)
        self.assertIs(context["general_reachability_proved"], False)

    def test_rejected_writer_context_keeps_directives_and_weak_references_visible(self):
        directive = b" /include:__WSAFDIsSet /alternatename:safe=__WSAFDIsSet"
        raw = coff([{"name": "__WSAFDIsSet"}, {"name": "safeweak", "storage": 105,
                    "aux": [struct.pack("<II10s", 0, 3, b"\0" * 10)]}],
                   section_name=".drectve", data=directive, section_flags=0x00100A00)
        _, context = self.rejected_writer_context(raw)
        self.assertEqual(context["linker_directive_count"], 1)
        self.assertEqual(context["linker_directives"][0]["text"], directive.decode("ascii"))
        self.assertEqual(context["linker_directives"][0]["sha256"], review.digest(directive))
        self.assertEqual(context["weak_reference_count"], 1)
        weak = context["weak_references"][0]
        self.assertEqual((weak["index"], weak["target_index"], weak["search"]), (1, 0, 3))
        self.assertIs(weak["target_is_forbidden_primary"], True)
        self.assertEqual(context["forbidden_symbols"][0]["incoming_relocation_count"], 0)
        self.assertIn("WEAK_DIRECTIVE", context["graph_scope"])
        self.assertIs(context["general_reachability_proved"], False)

    def test_rejected_writer_context_bounds_and_marks_detail_truncation(self):
        symbols = [{"name": "wmain", "section": 1, "type": 0x20}] + [
            {"name": "WSA" + str(index).zfill(3) + "X" * 250} for index in range(96)]
        relocations = tuple((offset, offset // 8 + 1, 4) for offset in range(512))
        _, context = self.rejected_writer_context(coff(symbols, data=b"\0" * 512, relocations=relocations))
        self.assertEqual(context["forbidden_primary_count"], 96)
        self.assertLess(len(context["forbidden_symbols"]), 64)
        self.assertGreater(len(context["forbidden_symbols"]), 0)
        self.assertIs(context["details_truncated"], True)
        self.assertTrue(all(len(row["name"]) <= 200 for row in context["forbidden_symbols"]))

    def test_rejected_writer_context_preserves_original_error_when_diagnostics_fail(self):
        original = ValueError("ORIGINAL_REJECTION")
        with patch.object(review, "verify_writer_object", side_effect=original), \
                patch.object(review, "writer_rejection_diagnostic", side_effect=RuntimeError("DIAGNOSTIC_PARSE_FAILED")), \
                contextlib.redirect_stdout(io.StringIO()) as output, self.assertRaises(ValueError) as error:
            review.verify_writer_object_with_diagnostics(b"fabricated")
        self.assertIs(error.exception, original)
        context = json.loads(output.getvalue()[len(review.WRITER_REJECTION_PREFIX):])
        self.assertEqual(context["original_rejection"], "ORIGINAL_REJECTION")
        self.assertEqual(context["diagnostic_error"], "DIAGNOSTIC_PARSE_FAILED")
        self.assertIs(context["details_truncated"], True)
        with patch.object(review, "verify_writer_object", side_effect=original), \
                patch("builtins.print", side_effect=OSError("STDOUT_UNAVAILABLE")), self.assertRaises(ValueError) as error:
            review.verify_writer_object_with_diagnostics(b"fabricated")
        self.assertIs(error.exception, original)
        error, context = self.rejected_writer_context(b"x")
        self.assertIn("HEADER_TRUNCATED", str(error))
        self.assertIn("OBJECT_BYTES", context["diagnostic_error"])

    def test_rejected_writer_context_is_not_created_after_acceptance(self):
        raw = coff()
        with patch.object(review, "writer_rejection_diagnostic") as diagnostic, \
                contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(review.verify_writer_object_with_diagnostics(raw), review.verify_writer_object(raw))
        diagnostic.assert_not_called()
        self.assertEqual(output.getvalue(), "")

    def test_staged_writer_rejection_emits_context_and_stops_review(self):
        self.stage()
        self.outputs()
        (self.destination / "CNG-WfpLab-A750P0-Committed-Parent-Death-V1.obj").write_bytes(
            coff([{"name": "__WSAFDIsSet"}]))
        with contextlib.redirect_stdout(io.StringIO()) as output, self.assertRaisesRegex(
                ValueError, "FORBIDDEN_SYMBOL:__WSAFDIsSet"):
            review.verify_copy(self.destination, self.inputs, self.owner, require_outputs=True)
        self.assertIn(review.WRITER_REJECTION_PREFIX, output.getvalue())
        self.assertNotIn("COMMITTED_PARENT_DEATH_FIXTURE_COMPILED_STACK_REVIEW=", output.getvalue())

    def test_exact_nineteen_file_pins_include_unchanged_thirteen_file_legacy_closure(self):
        self.assertEqual(len(self.inputs), 19)
        self.assertEqual(len(review.v4.SOURCE_MANIFEST), 13)
        self.assertEqual(review.manifest(self.inputs), review.SOURCE_MANIFEST)
        for name, identity in review.v4.SOURCE_MANIFEST.items():
            self.assertEqual(review.SOURCE_MANIFEST[name], identity)
        self.assertEqual(set(review.SOURCE_MANIFEST), review.SOURCE_FILES)
        self.assertFalse((review.ROOT / review.BINDINGS).exists())

    def test_parent_death_closure_and_single_portable_fixture_are_exact(self):
        self.assertEqual(review.FIXTURES, {
            "committed-parent-death-fixture.exe": "a750p0_committed_parent_death_v1_test.cpp"})
        added = review.SOURCE_FILES - set(review.v4.SOURCE_MANIFEST)
        self.assertEqual(added, {
            review.CANDIDATE, "a750p0_committed_worker_exit_v1.hpp",
            "a750p0_committed_worker_exit_v1_windows.hpp", "a750p0_committed_parent_death_v1.hpp",
            "a750p0_committed_parent_death_v1_windows.hpp",
            "a750p0_committed_parent_death_v1_test.cpp"})
        self.assertEqual(len(review.SOURCE_FILES - set(review.FIXTURES.values())), 18)
        self.assertFalse(any("deadline" in name.casefold() for name in review.SOURCE_FILES))
        self.assertFalse(any("supervisor_death" in name.casefold() or "supervisor-death" in name.casefold()
                             for name in review.SOURCE_FILES))
        self.assertEqual(set(review.EXECUTABLES), {
            "committed-parent-death-readonly.exe", "CNG-WfpLab-A750P0-Committed-Parent-Death-V1.exe",
            "committed-parent-death-fixture.exe"})
        self.assertEqual(review.JOB_NAME, "windows-committed-parent-death-v1-compile-review")
        self.assertEqual(review.STAGING_NAME, "cng-a750p0-committed-parent-death-v1-compile-review")
        self.assertEqual(review.WINSOCK_EXPORTS, "committed-parent-death-winsock-exports.txt")

    def test_pinned_actual_sources_use_outer_held_parent_kill96_transfer_and_private_sentinel_roles(self):
        core = self.inputs["a750p0_committed_parent_death_v1.hpp"]
        entry = self.inputs[review.CANDIDATE]
        adapter = self.inputs["a750p0_committed_parent_death_v1_windows.hpp"]
        self.assertIn(b"kParentKillExit=96", core)
        self.assertEqual(adapter.count(b"TerminateProcess(parent.value,kParentKillExit)"), 1)
        self.assertNotIn(b"TerminateProcess(", entry)
        self.assertNotIn(b"TerminateProcess(worker", adapter)
        self.assertNotIn(b"TerminateProcess(supervisor", adapter)
        self.assertEqual(adapter.count(b"DuplicateHandle(parent.value,"), 2)
        self.assertNotIn(b"OpenJobObject", adapter)
        for marker in (b"class Sentinel", b"void SpawnSentinel()", b"DispatchSentinel(",
                       b"RunParent(", b"DispatchParent(", b"RunOuter(", b"CopyParentDeathControl(",
                       b"PROC_THREAD_ATTRIBUTE_JOB_LIST", b"PROC_THREAD_ATTRIBUTE_HANDLE_LIST",
                       b"IsProcessInJob(process,job", b"SetEvent(stop_.value)"):
            self.assertIn(marker, adapter)
        for marker in (b"ParentDeathParentRole(", b"ParentDeathOuterRole(", b"ObserveParentDeath(",
                       b"ParentDeathReaderCall", b"PrintParentDeath(", b"ParentDeathWorker(",
                       b"A750 P0 COMMITTED PARENT DEATH V1 - ISOLATED VM ONLY"):
            self.assertIn(marker, entry)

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

    def test_every_closed_source_is_individually_pinned(self):
        for name, original in self.inputs.items():
            changed_inputs = {**self.inputs, name: original + b"\n// mutation\n"}
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "PINNED_SOURCE_CHANGED:" + name):
                review.validate_inputs(changed_inputs)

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
            b'#include "../a750p0_committed_parent_death_v1_windows.hpp"', b"// omitted")}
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
        for executable in ("writer.exe", "../writer.exe", "committed-parent-death-fixture.exe "):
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
                     "readonly/a750p0_committed_parent_death_v1.hpp",
                     "writer/a750p0_committed_parent_death_v1_windows.hpp", "writer/" + review.BINDINGS):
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
        self.assertIn("COMMITTED_PARENT_DEATH_COMPILED_STACK_REVIEW=", output)
        self.assertIn("COMMITTED_PARENT_DEATH_FIXTURE_COMPILED_STACK_REVIEW=", output)
        self.assertEqual(output.count("COMMITTED_PARENT_DEATH_COMPILED_IDENTITY="), 3)
        self.assertIn("COMMITTED_PARENT_DEATH_WRITER_AND_READONLY_EXECUTED=False", output)
        review.cleanup_copy(self.destination, self.inputs, self.owner)
        self.assertFalse(self.destination.exists())

    def test_each_actual_output_requires_object_pe_and_exact_import_identity(self):
        self.stage()
        self.outputs()
        for executable in review.EXECUTABLES:
            object_name, _, imports_name = review.output_names(executable)
            for name, malformed in ((object_name, b"MZ" + b"\0" * 80),
                                    (executable, b"MZ" + b"\0" * 80),
                                    (imports_name, pure_imports(self.root / executable).encode())):
                path = self.destination / name
                original = path.read_bytes()
                path.write_bytes(malformed)
                with self.subTest(executable=executable, output=name), self.assertRaises(ValueError):
                    self.verify_outputs()
                path.write_bytes(original)
            path = self.destination / executable
            original = path.read_bytes()
            malformed = bytearray(original)
            optional = struct.unpack_from("<I", malformed, 60)[0] + 24
            struct.pack_into("<Q", malformed, optional + 72, 2 * 1024 * 1024)
            path.write_bytes(malformed)
            with self.subTest(executable=executable, inflated_stack=True), self.assertRaisesRegex(ValueError, "EXPECTED_ONE_MIB_STACK_RESERVE"):
                self.verify_outputs()
            path.write_bytes(original)

    def test_strict_writer_object_allows_required_apis_without_mutating_pure_policy(self):
        previous_policy = review.coff.FORBIDDEN
        for name in sorted(review.REQUIRED_WRITER_IMPORTS):
            for symbol in (name, "__imp_" + name):
                raw = coff([{"name": "wmain", "section": 1}, {"name": symbol}])
                with self.subTest(symbol=symbol):
                    report = review.verify_writer_object(raw)
                    self.assertEqual(report["objectSHA256"], review.digest(raw))
        self.assertIs(review.coff.FORBIDDEN, previous_policy)
        with self.assertRaises(ValueError):
            review.verify_fixture_object(coff([{"name": "__imp_DuplicateHandle"}]))

    def test_strict_writer_object_rejects_nonapproved_activity_in_all_primary_symbols(self):
        for name in ("FwpmNetEventEnum2", "FwpmFilterDeleteById0", "FwpmEngineSetOption0", "AuditSetSystemPolicy",
                     "RegSetValueExW", "RegOpenKeyExW", "socket", "connect", "WSAStartup", "GetExtendedTcpTable",
                     "WinHttpOpen", "CreateRemoteThreadEx", "NtCreateThreadEx", "RtlCreateUserThread"):
            for symbol in (name, "__imp_" + name):
                for section in (0, 1):
                    with self.subTest(symbol=symbol, section=section), self.assertRaisesRegex(ValueError, "WRITER_COFF_FORBIDDEN_SYMBOL"):
                        review.verify_writer_object(coff([{"name": symbol, "section": section}]))

    def test_strict_writer_coff_rejects_truncation_auxiliary_overlap_and_bad_relocations(self):
        valid = coff([{"name": "__imp_DuplicateHandle"}])
        for end in range(len(valid)):
            with self.subTest(truncated=end), self.assertRaises(ValueError):
                review.verify_writer_object(valid[:end])
        for raw in (changed(valid, 8, "<I", 0), changed(valid, 12, "<I", 0xffffffff),
                    changed(valid, 18, "<H", 8), changed(valid, 28, "<I", 1)):
            with self.subTest(header=raw[:20]), self.assertRaises(ValueError):
                review.verify_writer_object(raw)
        malformed = coff([{"name": "safe", "aux": [b"\0" * 18]}])
        with self.assertRaisesRegex(ValueError, "UNSUPPORTED_AUXILIARY_SHAPE"):
            review.verify_writer_object(malformed)
        raw = coff([{"name": "safe"}], data=b"\0" * 10, relocations=[(0, 0, 4)])
        with self.assertRaisesRegex(ValueError, "OVERLAPPING_TABLES"):
            review.verify_writer_object(changed(raw, 44, "<I", 60))
        for target in (1, 99999):
            with self.subTest(target=target), self.assertRaisesRegex(ValueError, "RELOCATION_SYMBOL_REFERENCE"):
                review.verify_writer_object(coff([{"name": "safe"}], relocations=[(0, target, 4)]))
        hidden = coff([{"name": "safe", "section": 1}, {"name": "__imp_CreateRemoteThreadEx"}])
        pointer = struct.unpack_from("<I", hidden, 8)[0]
        with self.assertRaisesRegex(ValueError, "FORBIDDEN_SYMBOL"):
            review.verify_writer_object(changed(hidden, pointer + 17, "<B", 1))

    def test_strict_writer_coff_accepts_real_shape_function_weak_and_section_auxiliaries(self):
        symbols = [
            {"name": ".file", "section": -2, "storage": 103, "aux": [b"fabricated.cpp\0\0\0\0"]},
            {"name": ".text", "section": 1, "storage": 3, "aux": [section_aux()]},
            {"name": "wmain", "section": 1, "type": 0x20, "aux": [struct.pack("<IIIIH", 0, 1, 0, 0, 0)]},
        ]
        self.assertEqual(review.verify_writer_object(coff(symbols))["auxiliarySymbolCount"], 3)
        for kind in (0, 0x20):
            symbols = [{"name": "weak", "storage": 105, "type": kind,
                        "aux": [struct.pack("<II10x", 2, 3)]}, {"name": "__imp_DuplicateHandle"}]
            with self.subTest(weak_type=kind):
                self.assertEqual(review.verify_writer_object(coff(symbols))["auxiliarySymbolCount"], 1)

    def test_writer_requires_every_api_and_correct_dll_origin(self):
        target = self.destination / "CNG-WfpLab-A750P0-Committed-Parent-Death-V1.exe"
        review.verify_writer_imports(writer_imports(target), target)
        for name in sorted(review.REQUIRED_WRITER_IMPORTS):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "REQUIRED_IMPORT_MISSING"):
                review.verify_writer_imports(writer_imports(target, missing=(name,)), target)
            wrong = "advapi32.dll" if "advapi32.dll" not in review.import_origin(name) else "kernel32.dll"
            with self.subTest(name=name, origin=wrong), self.assertRaisesRegex(ValueError, "WRONG_DLL"):
                review.verify_writer_imports(writer_imports(target, wrong_origin=(name, wrong)), target)

    def test_real_parent_death_writer_requires_sleep_from_kernel_only(self):
        self.assertIn("Sleep", review.REQUIRED_WRITER_IMPORTS)
        self.assertEqual(review.import_origin("Sleep"), {"kernel32.dll", "kernelbase.dll"})
        target = self.destination / "CNG-WfpLab-A750P0-Committed-Parent-Death-V1.exe"
        with self.assertRaisesRegex(ValueError, "REQUIRED_IMPORT_MISSING:Sleep"):
            review.verify_writer_imports(writer_imports(target, missing=("Sleep",)), target)
        for dll in ("advapi32.dll", "iphlpapi.dll", "fwpuclnt.dll"):
            with self.subTest(dll=dll), self.assertRaisesRegex(ValueError, "WRONG_DLL:Sleep"):
                review.verify_writer_imports(writer_imports(target, wrong_origin=("Sleep", dll)), target)

    def test_link_added_writer_imports_obey_the_application_symbol_policy(self):
        target = self.destination / "CNG-WfpLab-A750P0-Committed-Parent-Death-V1.exe"
        for name in ("FwpmCalloutAdd0", "FwpmConnectionPolicyAdd0", "CreateRemoteThread", "OpenServiceW"):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "FORBIDDEN_SYMBOL:" + name):
                review.verify_writer_imports(writer_imports(target, extra=(name,)), target)

    def test_real_parent_kill_duplicate_and_sentinel_require_exact_kernel_apis(self):
        target = self.destination / "CNG-WfpLab-A750P0-Committed-Parent-Death-V1.exe"
        for name in ("TerminateProcess", "DuplicateHandle", "IsProcessInJob", "SetEvent", "CreateEventW", "GetProcessId", "GetHandleInformation"):
            self.assertIn(name, review.REQUIRED_WRITER_IMPORTS)
            self.assertEqual(review.import_origin(name), {"kernel32.dll", "kernelbase.dll"})
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "REQUIRED_IMPORT_MISSING:" + name):
                review.verify_writer_imports(writer_imports(target, missing=(name,)), target)
            for dll in ("advapi32.dll", "iphlpapi.dll", "fwpuclnt.dll"):
                with self.subTest(name=name, dll=dll), self.assertRaisesRegex(ValueError, "WRONG_DLL:" + name):
                    review.verify_writer_imports(writer_imports(target, wrong_origin=(name, dll)), target)

    def test_writer_rejects_network_event_audit_registry_write_and_delete_imports(self):
        target = self.destination / "CNG-WfpLab-A750P0-Committed-Parent-Death-V1.exe"
        forbidden = ("FwpmNetEventEnum2", "FwpmNetEventSubscribe0", "FwpmFilterDeleteById0", "FwpmEngineSetOption0",
                     "AuditQuerySystemPolicy", "AuditSetSystemPolicy", "RegSetValueExW", "RegOpenKeyExW",
                     "socket", "connect", "WSAStartup", "GetExtendedTcpTable", "GetExtendedUdpTable", "WinHttpOpen")
        for name in forbidden:
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "FORBIDDEN_IMPORT"):
                review.verify_writer_imports(writer_imports(target, extra=(name,)), target)

    def test_writer_rejects_all_ordinals_unknown_dll_and_wrong_dump_target(self):
        target = self.destination / "CNG-WfpLab-A750P0-Committed-Parent-Death-V1.exe"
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
                     "TerminateProcess", "DuplicateHandle", "__imp_DuplicateHandle", "_DuplicateHandle@28",
                     "ExitProcess", "IsProcessInJob", "SetEvent", "CreateEventW",
                     "GetProcessId", "GetProcessTimes", "GetCurrentProcess", "GetCurrentProcessId",
                     "GetExitCodeProcess", "GetHandleInformation", "QueryFullProcessImageNameW",
                     "SetInformationJobObject", "InitializeProcThreadAttributeList", "ResumeThread",
                     "__imp_IsProcessInJob", "__imp_SetEvent"):
            for section in (0, 1):
                with self.subTest(name=name, section=section), self.assertRaises(ValueError):
                    review.verify_fixture_object(coff([{"name": "main", "section": 1}, {"name": name, "section": section}]))

    def test_fixture_link_crt_exception_never_allows_direct_application_call(self):
        target = self.destination / "committed-parent-death-fixture.exe"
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
        target = self.destination / "committed-parent-death-fixture.exe"
        for name in ("GetCurrentProcessToken", "GetCurrentProcessIdEx", "GetProcessId",
                     "TerminateProcessEx", "ExitProcessEx", "__imp_GetCurrentProcess"):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "FORBIDDEN_IMPORT|FIXTURE_REAL_API_IMPORT"):
                review.verify_imports(pure_imports(target, (name,)), fabricated_exports(), target, "fixture", coff())

    def test_crt_registration_link_imports_require_exact_names_and_runtime_dll(self):
        self.assertEqual(review.CRT_REGISTRATION_LINK_IMPORTS,
                         {"_register_thread_local_exe_atexit_callback", "_register_onexit_function"})
        self.assertEqual(review.CRT_REGISTRATION_DLL, "api-ms-win-crt-runtime-l1-1-0.dll")
        for name in sorted(review.CRT_REGISTRATION_LINK_IMPORTS):
            for kind in ("fixture", "readonly"):
                target = self.destination / ("committed-parent-death-" + kind + ".exe")
                output = pure_imports(target) + "\n    " + review.CRT_REGISTRATION_DLL + "\n        3C " + name + "\n"
                with patch.object(review, "CRT_REGISTRATION_LINK_IMPORTS", frozenset()), self.assertRaisesRegex(
                        ValueError, "REAL_API_IMPORT"):
                    review.verify_imports(output, fabricated_exports(), target, kind, coff())
                review.verify_imports(output, fabricated_exports(), target, kind, coff())
            writer_target = self.destination / (Path(review.CANDIDATE).stem + ".exe")
            output = writer_imports(writer_target, extra=(name,), wrong_origin=(name, review.CRT_REGISTRATION_DLL))
            review.verify_writer_imports(output, writer_target)
            for dll in ("KERNEL32.dll", "KERNELBASE.dll", "ADVAPI32.dll", "MSVCP140.dll",
                        "api-ms-win-crt-heap-l1-1-0.dll"):
                with self.subTest(name=name, dll=dll), self.assertRaises(ValueError):
                    review.verify_writer_imports(writer_imports(writer_target, extra=(name,), wrong_origin=(name, dll)), writer_target)
                for kind in ("fixture", "readonly"):
                    target = self.destination / ("committed-parent-death-" + kind + ".exe")
                    bad = pure_imports(target) + "\n    " + dll + "\n        3C " + name + "\n"
                    with self.subTest(name=name, dll=dll, kind=kind), self.assertRaises(ValueError):
                        review.verify_imports(bad, fabricated_exports(), target, kind, coff())

    def test_writer_sdk_guid_exception_is_exact_undefined_external_data_only(self):
        self.assertEqual(review.WRITER_GUID_DATA_SYMBOLS, {
            "FWPM_LAYER_ALE_AUTH_CONNECT_V4", "FWPM_LAYER_ALE_AUTH_CONNECT_V6",
            "FWPM_CONDITION_IP_REMOTE_ADDRESS", "FWPM_CONDITION_IP_PROTOCOL",
            "FWPM_CONDITION_IP_REMOTE_PORT", "FWPM_CONDITION_ALE_APP_ID"})
        frozen = self.inputs["wfp_lab/CNG-WfpLab-A750P0-Diagnostic-V4.cpp"]
        for name in sorted(review.WRITER_GUID_DATA_SYMBOLS):
            self.assertIn(name.encode(), frozen)
            raw = coff([{"name": name}])
            review.verify_writer_object(raw)
            with patch.object(review, "WRITER_GUID_DATA_SYMBOLS", frozenset()), self.assertRaisesRegex(
                    ValueError, "FORBIDDEN_SYMBOL"):
                review.verify_writer_object(raw)
            # Representative RIP-relative data address reference.
            review.verify_writer_object(coff([{"name": name}],
                data=b"\x48\x8d\x05\0\0\0\0\xc3", relocations=((3, 0, 4),)))
            for fields in ({"section": 1}, {"section": -1}, {"type": 0x20}, {"storage": 3},
                           {"storage": 105}, {"value": 16}, {"aux": (b"\0" * 18,)}):
                with self.subTest(name=name, fields=fields), self.assertRaisesRegex(ValueError, "GUID_DATA_SYMBOL_SHAPE"):
                    review.verify_writer_object(coff([{"name": name, **fields}]))

    def test_writer_sdk_guid_data_grant_does_not_allow_api_imports_thunks_or_other_roles(self):
        target = self.destination / (Path(review.CANDIDATE).stem + ".exe")
        for name in sorted(review.WRITER_GUID_DATA_SYMBOLS):
            for variant in (name.lower(), name + "Ex", "__imp_" + name, "_" + name):
                with self.subTest(name=variant), self.assertRaises(ValueError):
                    review.verify_writer_object(coff([{"name": variant}]))
            with self.subTest(name=name), self.assertRaises(ValueError):
                review.verify_writer_imports(writer_imports(target, extra=(name,),
                    wrong_origin=(name, "fwpuclnt.dll")), target)
            for checker in (review.verify_fixture_object, review.verify_readonly_object):
                with self.subTest(name=name, checker=checker.__name__), self.assertRaises(ValueError):
                    checker(coff([{"name": name}]))
        with self.assertRaises(ValueError):
            review.verify_writer_object(coff([{"name": "FWPM_LAYER_ALE_AUTH_LISTEN_V4"}]))

    def test_writer_rejection_diagnostic_distinguishes_allowed_guid_data_shape(self):
        raw = coff([{"name": "FWPM_CONDITION_ALE_APP_ID"}, {"name": "__imp_WSAStartup"}])
        diagnostic = review.writer_rejection_diagnostic(raw, ValueError("original"))
        self.assertEqual(diagnostic["forbidden_primary_count"], 1)
        self.assertEqual(diagnostic["forbidden_symbols"][0]["name"], "__imp_WSAStartup")
        bad = coff([{"name": "FWPM_CONDITION_ALE_APP_ID", "type": 0x20}])
        diagnostic = review.writer_rejection_diagnostic(bad, ValueError("original"))
        self.assertEqual(diagnostic["forbidden_primary_count"], 1)

    def test_crt_registration_near_names_thunks_and_direct_object_calls_are_rejected(self):
        for name in sorted(review.CRT_REGISTRATION_LINK_IMPORTS):
            for variant in (name.upper(), name + "Ex", name[1:], "__imp_" + name):
                target = self.destination / (Path(review.CANDIDATE).stem + ".exe")
                with self.subTest(name=variant), self.assertRaises(ValueError):
                    review.verify_writer_imports(writer_imports(target, extra=(variant,),
                        wrong_origin=(variant, review.CRT_REGISTRATION_DLL)), target)
                for kind in ("fixture", "readonly"):
                    target = self.destination / ("committed-parent-death-" + kind + ".exe")
                    output = pure_imports(target) + "\n    " + review.CRT_REGISTRATION_DLL + "\n        3C " + variant + "\n"
                    with self.subTest(name=variant, kind=kind), self.assertRaises(ValueError):
                        review.verify_imports(output, fabricated_exports(), target, kind, coff())
            for symbol in (name, "__imp_" + name):
                for section in (0, 1):
                    raw = coff([{"name": symbol, "section": section}])
                    for checker in (review.verify_writer_object, review.verify_fixture_object, review.verify_readonly_object):
                        with self.subTest(symbol=symbol, section=section, checker=checker.__name__), self.assertRaises(ValueError):
                            checker(raw)

    def test_fixture_imports_reject_activity_even_with_safe_application_object(self):
        target = self.destination / "committed-parent-death-fixture.exe"
        for name in ("WaitForSingleObject", "Sleep", "CreateFileMappingW", "CreateEventW", "SetEvent", "DuplicateHandle",
                     "IsProcessInJob", "GetProcessId", "GetHandleInformation", "GetExitCodeProcess",
                     "GetProcessTimes", "SetInformationJobObject", "TerminateJobObject"):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "FORBIDDEN_IMPORT|FIXTURE_REAL_API_IMPORT"):
                review.verify_imports(pure_imports(target, (name,)), fabricated_exports(), target, "fixture", coff())

    def test_default_readonly_object_excludes_writer_parent_and_sentinel_branches(self):
        target = self.destination / "committed-parent-death-readonly.exe"
        for name in ("?ParentDeathWorker@Fake@@", "?ObserveParentDeath@Fake@@", "?PrintParentDeath@Fake@@",
                     "?CopyParentDeathControl@Fake@@", "?RunOuter@windows@committed_parent_death_v1@p0@cng@@",
                     "?DispatchParent@windows@committed_parent_death_v1@p0@cng@@",
                     "?SpawnSentinel@Sentinel@windows@committed_parent_death_v1@p0@cng@@",
                     "?DispatchSentinel@windows@committed_parent_death_v1@p0@cng@@"):
            for section in (0, 1):
                with self.subTest(name=name, section=section), self.assertRaisesRegex(ValueError, "READONLY_WRITER_BRANCH_SYMBOL"):
                    review.verify_imports(pure_imports(target), fabricated_exports(), target, "readonly",
                                          coff([{"name": "wmain", "section": 1}, {"name": name, "section": section}]))

    def test_default_readonly_exact_msvc_status_symbol_requires_literal_bytes(self):
        self.assertEqual(len(review.READONLY_STATUS_LITERALS), 1)
        name, literal = next(iter(review.READONLY_STATUS_LITERALS.items()))
        self.assertEqual(name, "??_C@_0HB@GPMNIEFP@CNG_COMMITTED_PARENT_DEATH_V1?5d@")
        source = self.inputs[review.CANDIDATE]
        self.assertIn(literal[:-2] + b"\\n", source)
        raw = coff([{"name": name, "section": 1}], section_name=".rdata", data=literal,
                   section_flags=0x40401040)
        with patch.object(review, "READONLY_STATUS_LITERALS", {}), self.assertRaisesRegex(
                ValueError, "READONLY_WRITER_BRANCH_SYMBOL"):
            review.verify_readonly_object(raw)
        review.verify_readonly_object(raw)
        for data in (literal[:-1], literal.replace(b"dry_run=1", b"dry_run=0"), b"\0" * len(literal)):
            with self.subTest(data=data), self.assertRaisesRegex(ValueError, "READONLY_WRITER_BRANCH_SYMBOL"):
                review.verify_readonly_object(coff([{"name": name, "section": 1}],
                    section_name=".rdata", data=data, section_flags=0x40401040))

    def test_readonly_status_exception_rejects_undefined_function_and_writable_shapes(self):
        name, literal = next(iter(review.READONLY_STATUS_LITERALS.items()))
        for symbol in ({"name": name}, {"name": name, "section": 1, "type": 0x20},
                       {"name": name, "section": 1, "storage": 105},
                       {"name": name, "section": 1, "value": len(literal)}):
            with self.subTest(symbol=symbol), self.assertRaises(ValueError):
                review.verify_readonly_object(coff([symbol], section_name=".rdata", data=literal,
                                                  section_flags=0x40401040))
        for flags in (0xC0401040, 0x60401040, 0x40401060, 0x404010C0, 0x00401040):
            with self.subTest(flags=flags), self.assertRaises(ValueError):
                review.verify_readonly_object(coff([{"name": name, "section": 1}],
                    section_name=".rdata", data=literal, section_flags=flags))
        with self.assertRaisesRegex(ValueError, "READONLY_WRITER_BRANCH_SYMBOL"):
            review.verify_readonly_object(coff([{"name": name, "section": 1}],
                section_name=".text", data=literal, section_flags=0x40401040))

    def test_readonly_status_exception_rejects_near_names_and_every_section_relocation(self):
        name, literal = next(iter(review.READONLY_STATUS_LITERALS.items()))
        for variant in (name + "extra", name.lower(), name.replace("GPMNIEFP", "AAAAAAAA"),
                        "??_C@_0HB@GPMNIEFP@OtherParentDeathMessage@"):
            with self.subTest(name=variant), self.assertRaisesRegex(ValueError, "READONLY_WRITER_BRANCH_SYMBOL"):
                review.verify_readonly_object(coff([{"name": variant, "section": 1}],
                    section_name=".rdata", data=literal, section_flags=0x40401040))
        # An ADDR64 beginning before the literal would overlap it.  Reject all
        # relocations in its section, including writes before/after its range.
        for offset in (0, 3, 4, len(literal) + 4):
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "READONLY_WRITER_BRANCH_SYMBOL"):
                review.verify_readonly_object(coff([{"name": name, "section": 1, "value": 4},
                    {"name": "safe_target"}], section_name=".rdata", data=b"\0" * 4 + literal + b"\0" * 8,
                    section_flags=0x40401040, relocations=((offset, 1, 1),)))

    def test_readonly_literal_does_not_exempt_other_branch_or_api_symbols(self):
        name, literal = next(iter(review.READONLY_STATUS_LITERALS.items()))
        for hidden in ("?ParentDeathWorker@Fake@@", "?DispatchSentinel@Fake@@", "__imp_DuplicateHandle"):
            with self.subTest(hidden=hidden), self.assertRaises(ValueError):
                review.verify_readonly_object(coff([{"name": name, "section": 1}, {"name": hidden}],
                    section_name=".rdata", data=literal, section_flags=0x40401040))

    def test_default_readonly_symbols_and_imports_have_same_activity_boundary_as_pure_fixture(self):
        target = self.destination / "committed-parent-death-readonly.exe"
        for name in ("DuplicateHandle", "CreateProcessW", "TerminateProcess", "WaitForMultipleObjects", "SetEvent",
                     "CreateJobObjectW", "SetInformationJobObject", "MapViewOfFile", "GetProcessId", "FwpmEngineOpen0"):
            for symbol in (name, "__imp_" + name):
                for section in (0, 1):
                    with self.subTest(symbol=symbol, section=section), self.assertRaises(ValueError):
                        review.verify_imports(pure_imports(target), fabricated_exports(), target, "readonly",
                                              coff([{"name": "wmain", "section": 1}, {"name": symbol, "section": section}]))
            if name != "TerminateProcess":
                with self.subTest(import_name=name), self.assertRaises(ValueError):
                    review.verify_imports(pure_imports(target, (name,)), fabricated_exports(), target, "readonly", coff())
        for name in review.PURE_CRT_LINK_IMPORTS:
            for dll in ("KERNEL32.dll", "KERNELBASE.dll"):
                with self.subTest(crt_name=name, dll=dll), contextlib.redirect_stdout(io.StringIO()):
                    review.verify_imports(pure_imports(target, (name,), dll), fabricated_exports(), target, "readonly", coff())

    def test_malformed_activity_imports_cannot_hide_ordinals_or_unbound_dump_target(self):
        for kind in ("fixture", "readonly"):
            target = self.destination / ("committed-parent-death-fixture.exe" if kind == "fixture"
                                         else "committed-parent-death-readonly.exe")
            for suffix in ("        Ordinal 23\n", "        Ordinal malformed\n", "        ordinal 17\n"):
                with self.subTest(kind=kind, suffix=suffix), self.assertRaises(ValueError):
                    review.verify_imports(pure_imports(target) + suffix, fabricated_exports(), target, kind, coff())
            with self.subTest(kind=kind), self.assertRaisesRegex(ValueError, "DUMP_EXACT_OUTPUT_PATH_MISMATCH"):
                review.verify_imports(pure_imports(self.root / target.name), fabricated_exports(), target, kind, coff())

    def test_import_rows_accept_only_actual_named_metadata_and_summary_shapes(self):
        target = self.destination / "committed-parent-death-fixture.exe"
        output = pure_imports(target).replace("    KERNEL32.dll\n", "    KERNEL32.dll\n"
                    "          140006210 Import Address Table\n          140005138 Import Name Table\n"
                    "                    0 time date stamp\n                    0 Index of first forwarder reference\n")
        output += "\n  Summary\n\n        1000 .data\n        2000 .rdata\n        3000 .text\n"
        review.verify_imports(output, fabricated_exports(), target, "fixture", coff())
        marker = "Section contains the following imports:"
        malformed = (
            pure_imports(target).replace("1 WriteFile", "1 WriteFile!"),
            pure_imports(target).replace("1 WriteFile", "1 WriteFile hidden"),
            pure_imports(target).replace("    KERNEL32.dll", "    KERNEL32.dll hidden"),
            pure_imports(target).replace("    KERNEL32.dll\n", ""),
            f"Dump of file {target}\n  {marker}\n    KERNEL32.dll\n",
            pure_imports(target) + "\n  " + marker + "\n",
            pure_imports(target) + "\n  Summary\n        1 DuplicateHandle\n",
            pure_imports(target) + "\n  Section contains the following delay load imports:\n",
        )
        for text in malformed:
            with self.subTest(text=text), self.assertRaises(ValueError):
                review.verify_imports(text, fabricated_exports(), target, "fixture", coff())

    def test_import_review_has_no_unrecognized_kind_fallback(self):
        target = self.destination / "committed-parent-death-fixture.exe"
        with self.assertRaisesRegex(ValueError, "UNKNOWN_OUTPUT_KIND"):
            review.verify_imports(pure_imports(target), fabricated_exports(), target, "other", coff())

    def test_outer_parent_reader_control_printer_worker_and_sentinel_stacks_are_reported(self):
        report = review.audit_stack(committed_object(), pe())
        self.assertEqual(report["pe_stack_reserve_bytes"], 1048576)
        self.assertEqual(report["unmodeled_headroom_bytes"], 131072)
        self.assertEqual(set(report["longest_compiled_chain_bytes"]), {
            "main", "outer_role", "parent_role", "worker", "sentinel_dispatch",
            "sentinel_spawn", "control_snapshot", "printer"})
        self.assertEqual(set(report["required_function_frames"]), set(NAMES))
        self.assertEqual(set(report["reviewed_conservative_path_bytes"]), set(review.NESTED_PATHS))
        self.assertIn("parent_initial_midpoint_reader", report["reviewed_conservative_path_bytes"])
        self.assertIn("outer_final_reader", report["reviewed_conservative_path_bytes"])
        self.assertIn("outer_control_snapshot", report["reviewed_conservative_path_bytes"])
        self.assertIn("parent_creation", report["reviewed_conservative_path_bytes"])
        self.assertIn("sentinel_creation", report["reviewed_conservative_path_bytes"])
        self.assertIs(report["runtime_stack_bound_proved"], False)
        self.assertIs(report["images_executed"], False)

    def test_multiple_nested_parent_or_outer_reader_frames_cannot_hide_under_individual_frame_limit(self):
        for role in ("parent_run", "outer_run"):
            raw = committed_object(frames={role: 320000, "observe": 300000, "reader_run": 320000})
            with self.subTest(role=role), self.assertRaisesRegex(ValueError, "COMPILED_CHAIN_BUDGET_EXCEEDED"):
                review.audit_stack(raw, pe())

    def test_every_actual_anchor_and_spawn_helper_is_budgeted_without_stack_increase(self):
        for label in NAMES:
            with self.subTest(label=label), self.assertRaisesRegex(ValueError, "COMPILED_CHAIN_BUDGET_EXCEEDED"):
                review.audit_stack(committed_object(frames={label: 950000}), pe())
        for reserve in (0, 65536, 2 * 1024 * 1024):
            with self.subTest(reserve=reserve), self.assertRaisesRegex(ValueError, "EXPECTED_ONE_MIB_STACK_RESERVE"):
                review.audit_stack(committed_object(), pe(reserve))

    def test_every_required_anchor_must_be_unique_and_have_bound_unwind(self):
        for label in NAMES:
            names = {**NAMES, label: "unrelated_function"}
            with self.subTest(label=label), self.assertRaises(ValueError):
                review.audit_stack(committed_object(names=names), pe())
            name = NAMES[label] if label == "main" else NAMES[label] + "Other"
            names = {**NAMES, "duplicate_" + label: name}
            with self.subTest(duplicate=label), self.assertRaises(ValueError):
                review.audit_stack(committed_object(names=names), pe())
            raw = bytearray(committed_object())
            index = list(NAMES).index(label) * 3 + 2
            raw[20 + index * 40:28 + index * 40] = b".ignored"
            with self.subTest(unwind=label), self.assertRaises(ValueError):
                review.audit_stack(bytes(raw), pe())

    def test_legacy_worker_supervisor_and_deadline_anchors_cannot_substitute_for_parent_death_paths(self):
        for family, namespace in (("Committed", "committed_worker_exit_v1"),
                                  ("SupervisorDeath", "committed_supervisor_death_v1"),
                                  ("Deadline", "committed_deadline_v1")):
            replacements = {
                "worker": "?" + family + "Worker@Fake@@",
                "observe": "?Observe" + family + "@Fake@@",
                "outer_run": NAMES["outer_run"].replace("committed_parent_death_v1", namespace),
                "parent_run": NAMES["parent_run"].replace("committed_parent_death_v1", namespace),
                "sentinel_spawn": NAMES["sentinel_spawn"].replace("committed_parent_death_v1", namespace),
                "sentinel_dispatch": NAMES["sentinel_dispatch"].replace("committed_parent_death_v1", namespace),
            }
            for label, name in replacements.items():
                with self.subTest(family=family, label=label), self.assertRaises(ValueError):
                    review.audit_stack(committed_object(names={**NAMES, label: name}), pe())

    def test_actual_new_role_payload_reader_hook_and_frozen_reader_namespaces_are_required(self):
        replacements = {
            "outer_run": NAMES["outer_run"].replace("ParentDeathPayload", "SupervisorDeathPayload"),
            "parent_run": NAMES["parent_run"].replace("ParentDeathReaderCall", "SupervisorDeathReaderCall"),
            "parent_dispatch": NAMES["parent_dispatch"].replace("DispatchParent", "DispatchSupervisor"),
            "reader_call": NAMES["reader_call"].replace("ReaderCall", "FaultHook"),
            "reader_run": NAMES["reader_run"].replace("committed_worker_exit_v1", "committed_parent_death_v1"),
            "sentinel_spawn_role": NAMES["sentinel_spawn_role"].replace("committed_parent_death_v1", "committed_supervisor_death_v1"),
        }
        for label, name in replacements.items():
            with self.subTest(label=label), self.assertRaises(ValueError):
                review.audit_stack(committed_object(names={**NAMES, label: name}), pe())

    def test_required_anchor_cannot_be_disconnected_from_main(self):
        for label in ("outer_role", "parent_role", "worker", "sentinel_dispatch", "printer"):
            edges = {**EDGES, "main": tuple(x for x in EDGES["main"] if x != label)}
            with self.subTest(label=label), self.assertRaisesRegex(ValueError, "PATH_NOT_REACHABLE"):
                review.audit_stack(committed_object(edges=edges), pe())

    def test_new_role_helpers_must_bind_distinct_parent_and_sentinel_relocation_paths(self):
        for edges in ({**EDGES, "sentinel_spawn": ()},
                      {**EDGES, "sentinel_spawn": ("sentinel_spawn_role", "parent_spawn_role")},
                      {**EDGES, "outer_run": tuple(x for x in EDGES["outer_run"] if x != "parent_spawn_role")}):
            with self.subTest(edges=edges), self.assertRaisesRegex(ValueError, "PATH_REQUIRED|PATH_NOT_REACHABLE"):
                review.audit_stack(committed_object(edges=edges), pe())

    def test_each_nested_path_requires_local_edges_even_when_every_anchor_is_globally_reachable(self):
        # Attach every node to an unrelated globally reachable fanout while
        # deleting one real nesting edge; existence must not count as nesting.
        for left, right in (("outer_role", "outer_run"), ("parent_role", "parent_dispatch"),
                            ("parent_dispatch", "parent_run"), ("parent_run", "reader_call"),
                            ("outer_run", "reader_call"), ("reader_call", "observe"),
                            ("observe", "reader_run"), ("outer_run", "control_snapshot")):
            edges = {**EDGES, left: tuple(x for x in EDGES.get(left, ()) if x != right),
                     "printer": (right,)}
            with self.subTest(left=left, right=right), self.assertRaisesRegex(ValueError, "NESTED_COMPILED_PATH_NOT_REACHABLE"):
                review.audit_stack(committed_object(edges=edges), pe())

    def test_recursive_compiled_call_graph_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "RECURSIVE_COMPILED_GRAPH"):
            review.audit_stack(committed_object(edges={**EDGES, "printer": ("printer",)}), pe())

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
        with self.assertRaisesRegex(ValueError, "RELOCATION_(?:SYMBOL_)?REFERENCE"):
            review.audit_stack(bytes(malformed), pe())
        malformed = bytearray(raw)
        malformed[offsets[("parent_run", ".xdata")][0]] = 2
        with self.assertRaisesRegex(ValueError, "UNWIND_VERSION_OR_FLAGS"):
            review.audit_stack(bytes(malformed), pe())
        with self.assertRaises(ValueError):
            review.audit_stack(raw, pe()[:-1])


if __name__ == "__main__":
    unittest.main()

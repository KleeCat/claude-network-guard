"""Test only file preparation and COFF shape; never compile or run a Writer."""
import json
from pathlib import Path
import re
import struct
import tempfile
import unittest

import a750p0_v3_compile_review as review


class WriterCompileReviewTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="cng-compile-review-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.owner = {"GITHUB_RUN_ID": "100", "GITHUB_RUN_ATTEMPT": "1", "GITHUB_JOB": "fabricated"}
        self.inputs = {name: b"// fabricated header/test, no platform calls\n" for name in review.SHARED_FILES}
        self.inputs[review.CANDIDATE] = b"#if defined(CNG_ENABLE_LAB_APPLY)\n" + review.BARRIER + b"#endif\nint fabricated_only;\n"

    def test_real_repository_inputs_match_exact_reviewed_manifest(self):
        inputs = review.verify_inputs()
        self.assertEqual(set(inputs), review.SHARED_FILES | {review.CANDIDATE})
        self.assertIn(review.BARRIER, inputs[review.CANDIDATE])

    def test_only_one_exact_line_removed_in_memory(self):
        source = self.inputs[review.CANDIDATE]
        self.assertEqual(review.remove_exact_barrier(source), source.replace(review.BARRIER, b"", 1))

    def test_missing_duplicate_or_changed_barrier_rejected(self):
        source = self.inputs[review.CANDIDATE]
        for changed in (source.replace(review.BARRIER, b""), source + review.BARRIER,
                        source.replace(review.BARRIER, b" " + review.BARRIER),
                        source.replace(b"#if defined(CNG_ENABLE_LAB_APPLY)", b"#if 0")):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                review.remove_exact_barrier(changed)

    def test_fabricated_copy_preserves_headers_and_repository_input(self):
        destination = self.root / "staging"
        original = dict(self.inputs)
        receipt = review.stage_copy(destination, self.inputs, self.owner)
        self.assertEqual(original, self.inputs)
        self.assertEqual(receipt["shared_files_copied_unchanged"], 16)
        self.assertFalse(receipt["link_or_execution_authorized"])
        review.verify_copy(destination, self.inputs, require_object=False)

    def test_existing_destination_not_overwritten(self):
        destination = self.root / "existing"
        destination.mkdir()
        (destination / "sentinel").write_text("unchanged")
        with self.assertRaises(FileExistsError):
            review.stage_copy(destination, self.inputs, self.owner)
        with self.assertRaises(ValueError):
            review.cleanup_copy(destination, self.owner)
        self.assertEqual((destination / "sentinel").read_text(), "unchanged")

    def test_cleanup_requires_current_run_ownership_and_removes_partial_object(self):
        destination = self.root / "staging"
        review.stage_copy(destination, self.inputs, self.owner)
        (destination / review.OBJECT_NAME).write_bytes(b"partial compiler output")
        with self.assertRaises(ValueError):
            review.cleanup_copy(destination, {**self.owner, "GITHUB_RUN_ATTEMPT": "2"})
        self.assertTrue(destination.exists())
        review.cleanup_copy(destination, self.owner)
        self.assertFalse(destination.exists())

    def test_extra_source_path_rejected_before_writing(self):
        self.inputs["../escape.cpp"] = b"fabricated"
        with self.assertRaises(ValueError):
            review.stage_copy(self.root / "staging", self.inputs, self.owner)
        self.assertFalse((self.root / "staging").exists())

    def test_changed_header_or_candidate_after_copy_rejected(self):
        for index, relative in enumerate((review.CANDIDATE, "a750p0_matrix.hpp")):
            destination = self.root / str(index)
            review.stage_copy(destination, self.inputs, self.owner)
            with (destination / relative).open("ab") as handle:
                handle.write(b"// unexpected delta\n")
            with self.assertRaises(ValueError):
                review.verify_copy(destination, self.inputs, require_object=False)

    def test_unexpected_executable_file_rejected(self):
        destination = self.root / "staging"
        review.stage_copy(destination, self.inputs, self.owner)
        (destination / "unapproved.exe").write_bytes(b"MZ")
        with self.assertRaises(ValueError):
            review.verify_copy(destination, self.inputs, require_object=False)

    def test_object_requirement_rejects_missing_or_linked_pe(self):
        destination = self.root / "staging"
        review.stage_copy(destination, self.inputs, self.owner)
        with self.assertRaises(FileNotFoundError):
            review.verify_copy(destination, self.inputs, require_object=True)
        (destination / review.OBJECT_NAME).write_bytes(b"MZ" + b"\0" * 40)
        with self.assertRaises(ValueError):
            review.verify_copy(destination, self.inputs, require_object=True)

    def test_relocatable_amd64_coff_only(self):
        review.verify_object(struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 0, 0))
        for machine, sections, optional, flags in ((0x14c, 1, 0, 0), (0x8664, 0, 0, 0),
                                                  (0x8664, 1, 240, 0), (0x8664, 1, 0, 2)):
            with self.assertRaises(ValueError):
                review.verify_object(struct.pack("<HHIIIHH", machine, sections, 0, 0, 0, optional, flags))

    def test_cli_rejects_local_and_self_hosted_contexts(self):
        base = {"GITHUB_ACTIONS": "true", "RUNNER_OS": "Windows",
                "RUNNER_ENVIRONMENT": "github-hosted", "RUNNER_TEMP": str(self.root)}
        self.assertEqual(review.hosted_destination(base, "nt"), self.root / review.STAGING_NAME)
        for changed, platform in ((base, "posix"), ({**base, "GITHUB_ACTIONS": "false"}, "nt"),
                                  ({**base, "RUNNER_ENVIRONMENT": "self-hosted"}, "nt")):
            with self.assertRaises(ValueError):
                review.hosted_destination(changed, platform)

    def test_workflow_has_only_literal_object_compile_and_always_cleanup(self):
        workflow = (review.ROOT.parent / ".github/workflows/cng-v314-a750p0-candidate-source-contract.yml").read_text()
        match = re.search(r"(?ms)^  windows-v3-writer-object-review:\n(.*?)(?=^  [\w-]+:\n|\Z)", workflow)
        self.assertIsNotNone(match)
        job = match.group(1)
        commands = [line.strip() for line in job.splitlines() if line.strip().startswith("cl ")]
        self.assertEqual(len(commands), 1)
        self.assertIn(" /c ", commands[0])
        self.assertIn("/DCNG_ENABLE_LAB_APPLY /DCNG_ACK_LAB_BUILD", commands[0])
        self.assertNotRegex(job, r"(?i)/Fe|/link|upload-artifact|self-hosted|Start-Process|Invoke-Expression")
        self.assertIn('set "CL="', job)
        self.assertIn('set "_CL_="', job)
        self.assertIn("if: always()", job)
        self.assertIn("a750p0_v3_compile_review.py cleanup", job)

    def test_scope_manifest_and_a732_have_distinct_meanings(self):
        manifest = json.loads((review.ROOT / "a732_wfp_guest_approval_manifest.json").read_text())
        self.assertEqual(manifest["authorization"]["state"], "NOT_GRANTED")
        source = (review.ROOT / review.CANDIDATE).read_bytes()
        self.assertEqual(source.splitlines(keepends=True).count(review.BARRIER), 1)


if __name__ == "__main__":
    unittest.main()

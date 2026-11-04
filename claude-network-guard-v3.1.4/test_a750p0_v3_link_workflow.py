"""Check the approved link-only job without compiling/linking a Writer locally."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parent
WORKFLOW = ROOT.parent / ".github/workflows/cng-v314-a750p0-candidate-source-contract.yml"


def link_job(workflow):
    match = re.search(r"(?ms)^  windows-v3-writer-link-review:\n(.*?)(?=^  [\w-]+:\n|\Z)", workflow)
    if not match:
        raise ValueError("LINK_REVIEW_JOB_MISSING")
    return match.group(1)


def audit_approved_job(workflow):
    job = link_job(workflow)
    errors = []
    if re.findall(r"^    if: (.+)$", job, re.MULTILINE) != ["${{ success() }}"]:
        errors.append("LINK_REVIEW_REQUIRES_SUCCESSFUL_STATIC_GUARD")
    if "    runs-on: windows-2022\n" not in job or "persist-credentials: false" not in job:
        errors.append("HOSTED_READONLY_CHECKOUT_REQUIRED")
    if re.search(r"(?i)self-hosted|upload-artifact|Start-Process|Invoke-Expression|Remove-Item", job):
        errors.append("UNEXPECTED_EXECUTION_OR_PUBLICATION")
    commands = [line.strip() for line in job.splitlines()]
    native = [line for line in commands if re.match(r"(?i)(?:cl|link|dumpbin)\s", line)]
    if len(native) != 4 or not all(native[i].startswith(prefix) for i, prefix in enumerate(("cl ", "link ", "dumpbin /imports ", "dumpbin /exports "))):
        errors.append("EXACT_COMPILE_LINK_INSPECT_SEQUENCE_REQUIRED")
    else:
        compile_command, link_command, imports_command, exports_command = native
        if " /c /DCNG_ENABLE_LAB_APPLY /DCNG_ACK_LAB_BUILD " not in compile_command:
            errors.append("WRITER_OBJECT_CONFIGURATION_REQUIRED")
        for flag in ("/WX", "/MACHINE:X64", "/SUBSYSTEM:CONSOLE", "/INCREMENTAL:NO", "/DYNAMICBASE", "/NXCOMPAT", "/MANIFEST:EMBED"):
            if flag not in link_command:
                errors.append("LINK_FLAG_MISSING:" + flag)
        if any(lib not in link_command for lib in ("Fwpuclnt.lib", "Rpcrt4.lib", "Advapi32.lib", "Iphlpapi.lib", "Ws2_32.lib")):
            errors.append("REVIEWED_SYSTEM_LIBRARIES_REQUIRED")
        if re.search(r"(?i)/DLL\b|/ENTRY:|/NODEFAULTLIB", link_command):
            errors.append("UNREVIEWED_LINK_MODE")
        if "writer-imports.txt" not in imports_command:
            errors.append("IMPORT_EVIDENCE_REQUIRED")
        if 'dumpbin /exports "%SystemRoot%\\System32\\ws2_32.dll" > ' not in exports_command or "writer-winsock-exports.txt" not in exports_command:
            errors.append("SAME_RUNNER_WINSOCK_EXPORT_EVIDENCE_REQUIRED")
    for variable in ("CL", "_CL_", "LINK", "_LINK_"):
        if 'set "' + variable + '="' not in job:
            errors.append("INHERITED_OVERRIDE_NOT_CLEARED:" + variable)
    for operation in ("prepare", "verify", "cleanup"):
        expected = "& python -B claude-network-guard-v3.1.4/a750p0_v3_link_review.py " + operation
        if commands.count(expected) != 1:
            errors.append("SCOPED_HELPER_REQUIRED:" + operation)
    if ('V3_LINK_WINSOCK_SHA256=$hash' not in job
            or '-cne $env:V3_LINK_WINSOCK_SHA256' not in job):
        errors.append("WINSOCK_DLL_IDENTITY_BEFORE_AND_AFTER_REQUIRED")
    if "        if: always()\n" not in job:
        errors.append("ALWAYS_CLEANUP_REQUIRED")
    # The reviewed binary may occur only as linker output or dumpbin input.
    for line in commands:
        if "writer-review.exe" in line and not line.startswith(("link ", "dumpbin /imports ")):
            errors.append("WRITER_EXECUTION_COMMAND_FORBIDDEN")
    return errors


class ApprovedLinkWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.workflow = WORKFLOW.read_text(encoding="utf-8")

    def test_approved_job_requires_successful_guard_and_scope_checks(self):
        self.assertEqual(audit_approved_job(self.workflow), [])

    def test_bypassing_or_removing_job_guard_is_rejected(self):
        for replacement in ("    if: ${{ true }}\n", "    if: ${{ always() }}\n", ""):
            changed = self.workflow.replace("    if: ${{ success() }}\n", replacement, 1)
            self.assertIn("LINK_REVIEW_REQUIRES_SUCCESSFUL_STATIC_GUARD", audit_approved_job(changed))

    def test_binary_invocation_and_upload_are_rejected(self):
        anchor = "  windows-v3-writer-link-review:\n"
        for injected, expected in (("          & writer-review.exe\n", "WRITER_EXECUTION_COMMAND_FORBIDDEN"),
                                   ("      - uses: actions/upload-artifact@v4\n", "UNEXPECTED_EXECUTION_OR_PUBLICATION")):
            changed = self.workflow.replace(anchor, anchor + injected, 1)
            self.assertIn(expected, audit_approved_job(changed))

    def test_cleanup_override_and_link_mode_regressions_are_rejected(self):
        job = link_job(self.workflow)
        for before, after, expected in (
            ('set "LINK="', 'rem removed override reset', "INHERITED_OVERRIDE_NOT_CLEARED:LINK"),
            ("/SUBSYSTEM:CONSOLE", "/SUBSYSTEM:WINDOWS", "LINK_FLAG_MISSING:/SUBSYSTEM:CONSOLE"),
            ("link /nologo", "link /DLL /nologo", "UNREVIEWED_LINK_MODE"),
            ("        if: always()\n", "", "ALWAYS_CLEANUP_REQUIRED"),
            ('V3_LINK_WINSOCK_SHA256=$hash', 'removed DLL identity', "WINSOCK_DLL_IDENTITY_BEFORE_AND_AFTER_REQUIRED"),
        ):
            changed = self.workflow.replace(job, job.replace(before, after, 1), 1)
            self.assertIn(expected, audit_approved_job(changed))


if __name__ == "__main__":
    unittest.main()

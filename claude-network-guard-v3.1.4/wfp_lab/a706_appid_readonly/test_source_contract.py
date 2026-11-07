"""Offline source contracts only; no Windows API, compiler or process runs."""

from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parent
PROBE = (ROOT / "IdentityProbe.cs").read_text()
SUPERVISOR = (ROOT / "JobSupervisor.cs").read_text()
RUNNER = (ROOT / "Run-ReadOnlyAppId.ps1").read_text()


def imports(source):
    return set(re.findall(r"static extern (?:\w+\s+)+(\w+)\s*\(", source))


class SourceContracts(unittest.TestCase):
    def test_wfp_imports_are_exactly_two_read_only_calls(self):
        self.assertEqual(imports(PROBE), {
            "FwpmGetAppIdFromFileName0", "FwpmFreeMemory0", "IsProcessInJob"
        })
        self.assertEqual(imports(SUPERVISOR), {
            "CreateJobObjectW", "SetInformationJobObject", "QueryInformationJobObject",
            "AssignProcessToJobObject", "IsProcessInJob", "TerminateJobObject", "CloseHandle",
            "QueryJobProcessIds", "QueryFullProcessImageNameW"
        })

    def test_sources_have_no_network_or_wfp_writer_entrypoints(self):
        combined = PROBE + SUPERVISOR + RUNNER
        for forbidden in (
            "FwpmEngineOpen", "FwpmFilter", "FwpmTransaction", "FwpmSubLayer",
            "FwpmNetEvent", "System.Net", "Socket(", "HttpClient", "WebClient",
            "Invoke-WebRequest", "Start-BitsTransfer", "Set-Net", "auditpol",
        ):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, combined)

    def test_parent_is_assigned_before_go_and_descendant_before_child_go(self):
        assign = SUPERVISOR.index("Require(AssignProcessToJobObject(job,process.Handle)")
        membership = SUPERVISOR.index("Require(IsProcessInJob(process.Handle,job")
        go = SUPERVISOR.index('process.StandardInput.WriteLine("GO "+nonce)')
        self.assertLess(assign, membership)
        self.assertLess(membership, go)
        main = PROBE[PROBE.index("public static int Main"):]
        self.assertLess(main.index("Console.ReadLine()"), main.index("GuardRoot(nonce,root)"))
        self.assertLess(main.index("Console.ReadLine()"), main.index("return Child("))
        self.assertLess(PROBE.index("CHILD_JOB_MEMBERSHIP"), PROBE.index('child.StandardInput.WriteLine("GO "+nonce)'))

    def test_owned_job_is_unnamed_and_every_forced_cleanup_rejects(self):
        self.assertIn("CreateJobObjectW(IntPtr.Zero,null)", SUPERVISOR)
        self.assertIn("limits.BasicLimitInformation.LimitFlags=0x2000", SUPERVISOR)
        self.assertEqual(SUPERVISOR.count("result.ForcedTermination=true; result.Success=false;"), 2)
        for marker in ("process.Dispose()", "JOB_NOT_EMPTY", "result.JobClosed=CloseHandle(job)"):
            self.assertIn(marker, SUPERVISOR)
        self.assertIn("$execution.ForcedTermination", RUNNER)
        self.assertIn("$execution.TotalProcesses -ne $ExpectedProcesses", RUNNER)

    def test_runtime_delete_requires_ownership_after_fresh_root_check(self):
        fresh = RUNNER.index("throw 'FRESH_RUNTIME_ROOT_REQUIRED'")
        create = RUNNER.index("[IO.Directory]::CreateDirectory($runRoot)")
        own = RUNNER.index("$ownedRun=$true")
        cleanup = RUNNER.index("if ($ownedRun -and (Test-Path -LiteralPath $runtime))")
        delete = RUNNER.index("Remove-Item -LiteralPath $runtime -Recurse -Force")
        self.assertIn("$ownedRun=$false", RUNNER[:fresh])
        self.assertLess(fresh, create)
        self.assertLess(create, own)
        self.assertLess(own, cleanup)
        self.assertLess(cleanup, delete)
        self.assertEqual(RUNNER.count("Remove-Item"), 1)

    def test_every_native_query_is_bounded_pinned_and_freed(self):
        self.assertIn("blob.Size>=2 && blob.Size<=MaximumBlobBytes", PROBE)
        self.assertIn("new UnicodeEncoding(false,false,true)", PROBE)
        self.assertIn("FileMode.Open,FileAccess.Read,FileShare.Read", PROBE)
        self.assertIn("IMAGE_CHANGED_DURING_QUERY", PROBE)
        self.assertIn("finally { if(memory!=IntPtr.Zero) FwpmFreeMemory0(ref memory); }", PROBE)
        self.assertIn("appid_hex", PROBE)
        self.assertIn("appid_sha256", PROBE)

    def test_parent_child_paths_are_closed_to_two_fictional_images(self):
        self.assertIn('@"C:\\CDKTemp\\CNG-A706-ReadOnly-"+nonce', PROBE)
        self.assertIn('@"runtime\\A\\probe.exe"', PROBE)
        self.assertIn('@"runtime\\B\\probe.exe"', PROBE)
        self.assertIn("EXACT_FIXTURE_IMAGE", PROBE)
        self.assertIn("REPARSE_POINT_REFUSED", PROBE)
        self.assertIn("info.UseShellExecute=false", PROBE)
        self.assertIn('ProcessStartInfo(path,"--self "+nonce', PROBE)

    def test_matrix_has_seven_runs_nine_queries_without_semantics_assumption(self):
        cases = re.findall(r"Invoke-Probe '(R\d\d)'", RUNNER)
        self.assertEqual(cases, [f"R{i:02d}" for i in range(1, 8)])
        self.assertEqual(RUNNER.count("@('--child',$Nonce,$runRoot,$b) 2"), 2)
        self.assertIn("$result.NativeAppIdQueries -ne 9", RUNNER)
        self.assertIn("Measured comparisons only", RUNNER)
        self.assertNotRegex(RUNNER, r"if\s*\([^\n]*SamePathAfterUpdate_AppIdEqual")

    def test_sources_are_pinned_before_compile_or_process_run(self):
        pins = RUNNER.index("throw 'SOURCE_HASH_MISMATCH'")
        compile_ = RUNNER.index("Add-Type -TypeDefinition")
        first_run = RUNNER.index("$r1=Invoke-Probe")
        self.assertLess(pins, compile_)
        self.assertLess(compile_, first_run)
        self.assertIn("/platform:x64 /optimize+", RUNNER)
        self.assertIn("/target:winexe", RUNNER)
        self.assertIn("AuthenticodeTrustChecked=$false", RUNNER)


if __name__ == "__main__":
    unittest.main()

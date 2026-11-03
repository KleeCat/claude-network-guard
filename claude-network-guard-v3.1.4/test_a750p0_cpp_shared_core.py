"""Build actual shared C++ logic against fabricated inputs; never call WFP."""
import json
import hashlib
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent


class SharedCppCoreTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        compiler = shutil.which("g++")
        if not compiler:
            raise unittest.SkipTest("g++ unavailable; shared C++ runtime checks not executed")
        cls.work = tempfile.TemporaryDirectory(prefix="cng-shared-core-")
        cls.addClassCleanup(cls.work.cleanup)
        cls.binaries = {}
        for name in ("matrix", "sixkey_recovery", "experiment"):
            destination = Path(cls.work.name) / name
            subprocess.run([compiler, "-std=c++17", "-Wall", "-Wextra", "-Werror", "-pedantic",
                            str(ROOT / f"a750p0_{name}_test.cpp"), "-o", str(destination)],
                           check=True, capture_output=True, text=True, timeout=60)
            cls.binaries[name] = destination

    def test_shared_matrix_runtime_and_exact_30_case_binding(self):
        binary = self.binaries["matrix"]
        result = subprocess.run([binary], check=True, capture_output=True, text=True, timeout=10)
        self.assertRegex(result.stdout, r"MATRIX_SHARED_CORE_CASES=[1-9][0-9]*\n")
        self.assertIn("REAL_TRAFFIC_EXECUTED=False\n", result.stdout)
        dump = subprocess.run([binary, "--dump-plan"], check=True, capture_output=True,
                              text=True, timeout=10).stdout.splitlines()
        plan = json.loads((ROOT / "a750p0_source_only_30_case_plan.json").read_text())
        self.assertEqual(dump, [r["invocation_id"] + "|" + r["expected_outcome"]
                                for r in plan["planned_invocations"]])

    def test_shared_sixkey_recovery_fake_backend_runtime(self):
        result = subprocess.run([self.binaries["sixkey_recovery"]], check=True,
                                capture_output=True, text=True, timeout=10)
        self.assertRegex(result.stdout, r"SIXKEY_SHARED_CORE_CASES=[1-9][0-9]*\n")
        self.assertIn("REAL_WFP_EXECUTED=False\n", result.stdout)

    def test_shared_experiment_always_observes_after_active_failure(self):
        result = subprocess.run([self.binaries["experiment"]], check=True,
                                capture_output=True, text=True, timeout=10)
        self.assertRegex(result.stdout, r"EXPERIMENT_SHARED_CORE_CASES=[1-9][0-9]*\n")
        self.assertIn("REAL_WFP_EXECUTED=False\n", result.stdout)


class SharedCppScopeTests(unittest.TestCase):
    def test_exact_shared_sources_match_reviewed_manifest(self):
        manifest = json.loads((ROOT / "a750p0_shared_core_manifest.json").read_text())
        expected = {"a750p0_matrix.hpp", "a750p0_matrix_test.cpp", "a750p0_sixkey_recovery.hpp",
                    "a750p0_sixkey_recovery_test.cpp", "a750p0_sixkey_recovery_windows.hpp",
                    "a750p0_sixkey_recovery_windows_compile.cpp", "a750p0_supervised_worker_windows.hpp",
                    "a750p0_supervised_worker_fixture.cpp", "a750p0_experiment.hpp",
                    "a750p0_experiment_test.cpp"}
        self.assertEqual(set(manifest["sources"]), expected)
        for name, identity in manifest["sources"].items():
            with self.subTest(name=name):
                content = (ROOT / name).read_bytes()
                self.assertEqual(identity, {"sha256": hashlib.sha256(content).hexdigest().upper(),
                                            "bytes": len(content)})

    def test_windows_recovery_adapter_has_only_exact_read_operations(self):
        source = (ROOT / "a750p0_sixkey_recovery_windows.hpp").read_text()
        self.assertEqual(set(re.findall(r"\b(Fwpm\w+)\s*\(", source)), {
            "FwpmEngineOpen0", "FwpmEngineClose0", "FwpmTransactionBegin0",
            "FwpmTransactionAbort0", "FwpmProviderGetByKey0", "FwpmSubLayerGetByKey0",
            "FwpmFilterGetByKey0", "FwpmFreeMemory0"})
        self.assertIn("FwpmTransactionBegin0(engine, FWPM_TXN_READ_ONLY)", source)

    def test_supervisor_has_no_wfp_or_breakaway_path_and_observes_before_close(self):
        source = (ROOT / "a750p0_supervised_worker_windows.hpp").read_text()
        self.assertNotRegex(source, r"\bFwpm\w+|CREATE_BREAKAWAY_FROM_JOB|BREAKAWAY_OK|"
                            r"CREATE_NO_WINDOW|OpenJobObject|DuplicateHandle|WSAStartup|ShellExecute")
        self.assertIn("PROC_THREAD_ATTRIBUTE_HANDLE_LIST", source)
        self.assertIn("CREATE_SUSPENDED|DETACHED_PROCESS|EXTENDED_STARTUPINFO_PRESENT", source)
        spawn = source[source.index("template<class BeforeResume>"):source.index("template<class Payload> struct Shared")]
        self.assertLess(spawn.index("AssignProcessToJobObject"), spawn.index("ResumeThread"))
        run = source[source.index("template<class Payload> RunResult<Payload> Run"):]
        self.assertLess(run.index("rescue.EmptyBefore"), run.index("rescue.handle.Close"))
        self.assertIn("if (result.payload_stable) result.payload=s.payload;", run)
        self.assertIn("FILE_SHARE_READ,nullptr", run)


if __name__ == "__main__":
    unittest.main()

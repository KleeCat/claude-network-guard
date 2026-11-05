"""Compile/run the socket-free portable TCP-tuple trace fixture only."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


class TcpTupleProbeFixtureTests(unittest.TestCase):
    def test_portable_constructed_trace_fixture(self):
        root = Path(__file__).resolve().parent
        compiler = shutil.which(os.environ.get("CXX", "g++"))
        self.assertIsNotNone(compiler, "a C++17 compiler is required for this fixture")
        with tempfile.TemporaryDirectory(prefix="cng-tcp-tuple-probe-v1-") as temp:
            output = Path(temp) / ("probe-fixture.exe" if os.name == "nt" else "probe-fixture")
            compiled = subprocess.run(
                [compiler, "-std=c++17", "-Wall", "-Wextra", "-Werror", "-pedantic", "-O2",
                 str(root / "a750p0_tcp_tuple_probe_v1_test.cpp"), "-o", str(output)],
                capture_output=True, text=True, timeout=90, check=False,
            )
            self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
            fixture = subprocess.run([str(output)], capture_output=True, text=True,
                                     timeout=30, check=False)
            self.assertEqual(fixture.returncode, 0, fixture.stdout + fixture.stderr)
            self.assertRegex(fixture.stdout, r"TCP tuple probe constructed checks=\d+ PASS")


if __name__ == "__main__":
    unittest.main()

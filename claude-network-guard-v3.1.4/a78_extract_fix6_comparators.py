"""A7.8 compile the exact FIX6 C++ comparison functions in an offline mock.

Reads only the pinned FIX6 UTF-8 source and a local harmless test harness.
Extracts the two comparison functions verbatim, then builds/runs ONLY a
standalone Linux mock executable; never builds/runs the WFP lab writer.
No real Windows, WFP, TUN, proxy, network or HOST inspection.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parent
FIX6 = ROOT / "wfp_lab" / "CNG-WfpLab-FIX6-StrictReadback-NotRun.cpp"
HARNESS = ROOT / "a78_fix6_comparator_mock_harness.cpp"
EXPECTED_SHA256 = "D9F59A9856C441F4A0739CC210B9D01CB5319F48286236FF9440E1C3539D953E"
FUNCTIONS = ("StrictConditionEqual", "StrictConditionsEqual")
INJECTION_MARKER = "// A78_INSERT_PINNED_FIX6_COMPARATORS_VERBATIM"


def verified_fix6_text(blob: bytes) -> str:
    if hashlib.sha256(blob).hexdigest().upper() != EXPECTED_SHA256:
        raise ValueError("A78_FIX6_PINNED_SHA256_MISMATCH")
    return blob.decode("utf-8", errors="strict")


def extract_function(text: str, name: str) -> str:
    signature = "bool " + name + "("
    if text.count(signature) != 1:
        raise ValueError("A78_FUNCTION_MISSING_OR_DUPLICATED_" + name)
    first = text.index(signature)
    opening = text.find("{", first)
    if opening < 0 or opening - first > 400:
        raise ValueError("A78_FUNCTION_OPEN_BRACE_INVALID_" + name)
    depth = 0
    for i in range(opening, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                function = text[first:i + 1]
                # Guardrails on the extracted fragment; the pinned source is
                # independently reviewed and must remain byte-identical.
                if not function.endswith("}") or len(function) > 4000:
                    raise ValueError("A78_FUNCTION_SIZE_INVALID_" + name)
                for forbidden in (
                    "FwpmFilterAdd", "FwpmEngineOpen", "CreateProcess",
                    "RegGetValue", "GetAdaptersAddresses", "system(",
                    "ShellExecute", "LoadLibrary",
                ):
                    if forbidden in function:
                        raise ValueError("A78_EXTRACTED_UNSAFE_SYMBOL_" + name)
                return function
    raise ValueError("A78_FUNCTION_UNTERMINATED_" + name)


def make_mock_translation_unit(source: str, harness: str) -> str:
    if harness.count(INJECTION_MARKER) != 1:
        raise ValueError("A78_HARNESS_INJECTION_MARKER_INVALID")
    strict = "\n\n".join(extract_function(source, name) for name in FUNCTIONS)
    if "Fwpm" in strict or "#include" in strict or "wmain" in strict:
        raise ValueError("A78_EXTRACTION_BOUNDARY_VIOLATION")
    return harness.replace(INJECTION_MARKER, strict)


def main() -> int:
    source = verified_fix6_text(FIX6.read_bytes())
    harness = HARNESS.read_text(encoding="utf-8")
    unit = make_mock_translation_unit(source, harness)
    print("A78_VERIFIED_UNMODIFIED_FIX6_SHA256=" + EXPECTED_SHA256, flush=True)
    print("A78_EXTRACTED_TWO_EXACT_STRICT_COMPARATORS_ONLY", flush=True)
    with tempfile.TemporaryDirectory(prefix="cng-a78-offline-only-") as root:
        root_dir = Path(root)
        generated = root_dir / "strict-comparator-mock-only.cpp"
        binary = root_dir / "strict-comparator-mock-only"
        generated.write_text(unit, encoding="utf-8")
        subprocess.run([
            "g++", "-std=c++17", "-O2", "-Wall", "-Wextra", "-Werror",
            "-pedantic", str(generated), "-o", str(binary),
        ], check=True, timeout=45)
        print("A78_MOCK_COMPARATOR_COMPILE_SUCCESS", flush=True)
        subprocess.run([str(binary)], check=True, timeout=10)
    print("A78_MOCK_EXECUTABLE_ONLY_NO_WFP_OR_WINDOWS_WRITER", flush=True)
    print("A78_PRODUCTION_AUTHORIZED=False", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())

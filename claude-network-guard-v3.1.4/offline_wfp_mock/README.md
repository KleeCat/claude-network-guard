# NON-WINDOWS WFP CONTROL-FLOW MOCK (NOT A WINDOWS SDK)

Files named `windows.h`, `fwpmu.h` and `rpcdce.h` here are intentionally incomplete **surrogates**. They exist only so ordinary Linux g++/clang++ can compile the existing `CNG-WfpLab.cpp` while linking against `mock_sdk.cpp`. The generated executable is a Linux ELF, not a Windows PE.

Fake engine events on stderr include `MOCK_ENGINE_OPEN`, `MOCK_TRANSACTION_BEGIN`, `MOCK_FILTER_STAGED`, `MOCK_TRANSACTION_COMMIT`, `MOCK_TRANSACTION_ABORT`, `MOCK_ENGINE_CLOSE`. No real firewall policy or network IO occurs. Simulated API failures are selected by the `CNG_MOCK_FAIL_STAGE` environment variable in tests.

**Crucial**: this harness does not model true Windows ABI/layout, Windows header signatures, API access permissions, packet classification semantics, filter arbitration, IPv6/UDP behavior, existing connection reauthorization or actual BFE cleanup. It cannot prove the WFP implementation works on Windows. Do not copy its headers into a Windows build, install mock binaries, or use mock output as evidence of network leak prevention.

Run from the package root:

```bash
python3 -m unittest test_cpp_mock -v
```

The test suite compiles and executes in a temporary Linux directory and deletes the temporary binary afterward.

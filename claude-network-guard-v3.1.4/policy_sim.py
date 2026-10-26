"""Claude Network Guard v3.0 - OFFLINE policy model.

This program does not access network, WFP, Windows firewall, registry or services.
It is NOT a firewall or a leak-prevention solution.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import ipaddress
import ntpath


class Decision(str, Enum):
    ALLOW_PROXY = "ALLOW_PROXY"
    BLOCK = "BLOCK"
    OUT_OF_SCOPE = "OUT_OF_SCOPE"


@dataclass(frozen=True)
class Result:
    decision: Decision
    reason: str


@dataclass(frozen=True)
class Attempt:
    executable: str
    host: str
    port: int
    protocol: str = "tcp"


def windows_path_identity(path: str) -> str:
    """Normalize test strings only; real WFP identity requires platform APIs."""
    if not path or not ntpath.isabs(path):
        raise ValueError("Executable must be a non-empty absolute Windows path")
    return ntpath.normcase(ntpath.normpath(path))


@dataclass(frozen=True)
class OfflinePolicy:
    # Explicitly enrolled executable paths; an unknown/new version is NOT protected.
    protected_executables: frozenset[str]
    local_proxy_ipv4: str = "127.0.0.1"
    local_proxy_port: int = 7898

    @classmethod
    def from_paths(cls, paths: list[str]) -> "OfflinePolicy":
        if not paths:
            raise ValueError("At least one explicitly registered application is required")
        return cls(frozenset(windows_path_identity(p) for p in paths))

    def evaluate(self, attempt: Attempt, *, proxy_verified: bool = True) -> Result:
        try:
            exe = windows_path_identity(attempt.executable)
        except ValueError:
            return Result(Decision.OUT_OF_SCOPE, "missing/invalid application identity")

        if exe not in self.protected_executables:
            return Result(Decision.OUT_OF_SCOPE, "executable not enrolled; NO protection claim")

        # Simulator is intentionally strict. Unknown protocol/target => blocked.
        if not proxy_verified:
            return Result(Decision.BLOCK, "proxy not verified")
        if attempt.protocol.lower() != "tcp":
            return Result(Decision.BLOCK, "only TCP to dedicated HTTP proxy is permitted")
        if attempt.port != self.local_proxy_port:
            return Result(Decision.BLOCK, "port is not dedicated proxy port")
        try:
            dest = ipaddress.ip_address(attempt.host)
            required = ipaddress.ip_address(self.local_proxy_ipv4)
        except ValueError:
            return Result(Decision.BLOCK, "non-literal IP / unapproved endpoint")
        if dest != required:
            return Result(Decision.BLOCK, "not the exact IPv4 proxy endpoint")
        return Result(Decision.ALLOW_PROXY, "explicitly enrolled application -> dedicated proxy")


# All paths below are static test fixtures, not a scan of the user's machine.
TEST_PATHS = [
    r"C:\Program Files\WindowsApps\Claude_3.6556.2.0_x64__pzs8sxrjxfjjc\app\claude.exe",
    r"C:\Program Files\WindowsApps\Claude_3.6556.2.0_x64__pzs8sxrjxfjjc\app\resources\cowork-svc.exe",
    r"C:\Users\Example\AppData\Roaming\Claude\claude-code\2.1.308\demo\claude.exe",
    r"C:\Users\Example\AppData\Roaming\npm\node_modules\@anthropic-ai\claude-code\bin\claude.exe",
]


def print_demo() -> None:
    policy = OfflinePolicy.from_paths(TEST_PATHS)
    cases = [
        ("npm proxy", Attempt(TEST_PATHS[3], "127.0.0.1", 7898)),
        ("desktop public IPv4", Attempt(TEST_PATHS[0], "1.1.1.1", 443)),
        ("desktop fake IPv4", Attempt(TEST_PATHS[0], "198.18.0.44", 443)),
        ("desktop public IPv6", Attempt(TEST_PATHS[0], "2606:4700:4700::1111", 443)),
        ("desktop other local", Attempt(TEST_PATHS[0], "127.0.0.1", 7897)),
        ("unregistered new version", Attempt(TEST_PATHS[0].replace("3.6556.2.0", "3.9999.1.0"), "1.1.1.1", 443)),
    ]
    print("=== OFFLINE MODEL DEMO (NO REAL ENFORCEMENT) ===")
    for label, attempt in cases:
        result = policy.evaluate(attempt)
        print(f"{label:28} {result.decision.value:15} {result.reason}")
    print("=== NOT A WFP INTEGRATION TEST ===")


if __name__ == "__main__":
    print_demo()

"""CNG v3.1: a testable description of intended LAB WFP BLOCK filters.

Zero WFP / OS / network calls. This intentionally models NEW flows only,
not Windows filter precedence, authorization, existing flows or proxy health.
"""
from __future__ import annotations

from dataclasses import dataclass
from ipaddress import ip_address


@dataclass(frozen=True)
class LabFilter:
    layer: str
    conditions: tuple[str, ...]
    action: str = "BLOCK"


LAB_FILTERS = (
    LabFilter("ALE_AUTH_CONNECT_V4", ("APP_ID == CNG-LabProbe.exe", "REMOTE_IPV4 != 127.0.0.1")),
    LabFilter("ALE_AUTH_CONNECT_V4", ("APP_ID == CNG-LabProbe.exe", "REMOTE_PORT != 7898")),
    LabFilter("ALE_AUTH_CONNECT_V4", ("APP_ID == CNG-LabProbe.exe", "IP_PROTOCOL != TCP")),
    LabFilter("ALE_AUTH_CONNECT_V6", ("APP_ID == CNG-LabProbe.exe",)),
)


def expected_result(target_exe: str, remote_ip: str, remote_port: int, protocol: str) -> str:
    """Expected abstract decision, not a claim about actual Windows behavior."""
    if target_exe.casefold() != "cng-labprobe.exe":
        return "OUT_OF_SCOPE"
    try:
        addr = ip_address(remote_ip)
    except ValueError:
        return "INVALID_NUMERIC_ADDRESS"
    if addr.version == 6:
        return "BLOCK"
    if str(addr) != "127.0.0.1" or remote_port != 7898 or protocol.lower() != "tcp":
        return "BLOCK"
    return "NO_BLOCK_RULE_MATCH"  # Not the same as assured ALLOW.

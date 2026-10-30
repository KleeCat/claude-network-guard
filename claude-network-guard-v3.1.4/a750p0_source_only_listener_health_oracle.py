"""Pure synthetic listener health gate for proposed 30-case A750P0 loopback plan.

NEVER binds sockets, sends traffic, runs a probe, modifies firewall or accesses
Guest. Synthetic health merely validates a plan, never proves live connectivity.
"""
from dataclasses import dataclass

EXPECTED_KEYS = (
    ("TCP", "127.0.0.1", 7898),
    ("TCP", "127.0.0.1", 7899),
    ("UDP", "127.0.0.1", 7898),
    ("TCP", "::1", 7898),
    ("UDP", "::1", 7898),
)
PHASES = ("BASELINE", "ACTIVE", "RECOVERED")
UDP_PING = "CNG_LAB_PING_001"
UDP_ACK = "CNG_LAB_ACK_001"


@dataclass(frozen=True)
class SyntheticListenerEligibility:
    code: str
    missing_or_unhealthy: tuple
    simulated_contract_consistent: bool
    actual_listener_created: bool = False
    actual_listener_health_proved: bool = False
    actual_case_executed: bool = False
    actual_wfp_attribution_proved: bool = False
    production_go: bool = False


def inspect_synthetic_listener_snapshot(phase_snapshots):
    """Validate shape, same pinned owner and fabricated health across all 3 phases."""
    if type(phase_snapshots) is not dict or set(phase_snapshots) != set(PHASES):
        raise ValueError("exactly three named phase snapshots required")
    expected = set(EXPECTED_KEYS)
    seen_owner = None
    failures = []
    for phase in PHASES:
        phase_data = phase_snapshots[phase]
        if not isinstance(phase_data, list) or len(phase_data) != 5:
            raise ValueError("exactly five planned endpoints per phase required")
        keys = set()
        for record in phase_data:
            if type(record) is not dict or set(record) != {
                "transport", "address", "port", "owner_id",
                "synthetic_healthy", "udp_ping", "udp_ack",
            }:
                raise ValueError("unexpected health record fields")
            key = (record["transport"], record["address"], record["port"])
            if key not in expected or key in keys:
                raise ValueError("out-of-scope or duplicate listener")
            keys.add(key)
            owner_id = record["owner_id"]
            if not isinstance(owner_id, str) or owner_id != "SYNTHETIC_OWNED_LISTENER_V1":
                raise ValueError("untrusted synthetic listener owner")
            if seen_owner is None:
                seen_owner = owner_id
            elif seen_owner != owner_id:
                raise ValueError("listener ownership changed")
            if type(record["synthetic_healthy"]) is not bool:
                raise ValueError("health must be a literal synthetic boolean")
            if record["transport"] == "UDP":
                if record["udp_ping"] != UDP_PING or record["udp_ack"] != UDP_ACK:
                    failures.append(phase + ":UDP_ACK_CONTRACT_MISMATCH")
            elif record["udp_ping"] is not None or record["udp_ack"] is not None:
                raise ValueError("unexpected TCP ACK contract")
            if not record["synthetic_healthy"]:
                failures.append(phase + ":" + "/".join(map(str, key)) + ":NOT_HEALTHY")
        if keys != expected:
            raise ValueError("missing endpoint")
    return SyntheticListenerEligibility(
        code=("SYNTHETIC_CONTRACT_MATCHED_NOT_OBSERVED"
              if not failures else "SYNTHETIC_LISTENER_UNVERIFIED"),
        missing_or_unhealthy=tuple(failures),
        simulated_contract_consistent=(len(failures) == 0),
    )

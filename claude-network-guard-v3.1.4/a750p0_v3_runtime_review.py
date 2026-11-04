"""Check the proposed V3 live-run scope using local files only.

A successful result describes an unexecuted proposal. It never grants runtime
permission, launches a process, contacts a VM, or changes the A732 manifest.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

import a750p0_v3_compile_review as source_review

ROOT = Path(__file__).resolve().parent
REVIEW = "a750p0_v3_runtime_review.json"
STATUS = "PREPARED_REQUIRES_EXPLICIT_RUNTIME_APPROVAL"
PHASES = ("BASELINE", "ACTIVE", "RECOVERED")
IDENTITIES = ("TARGET", "NONTARGET")
ENDPOINTS = (
    ("TCP4_PROXY_7898", "TCP", "127.0.0.1", 7898, "PASS_EXPECTED"),
    ("TCP4_OTHERPORT_7899", "TCP", "127.0.0.1", 7899, "BLOCK_EXPECTED"),
    ("UDP4_7898", "UDP", "127.0.0.1", 7898, "BLOCK_EXPECTED"),
    ("TCP6_7898", "TCP", "::1", 7898, "BLOCK_EXPECTED"),
    ("UDP6_7898", "UDP", "::1", 7898, "BLOCK_EXPECTED"),
)
FRESH_ENVIRONMENT_FIELDS = (
    "fresh_host_and_guest_guards", "fresh_guest_clock_utc", "fresh_guest_timezone",
)
UNOBSERVED_WFP_FIELDS = (
    "prewrite_sixkey_absence", "numeric_filter_ids", "numeric_layer_ids",
    "committed_readback", "final_sixkey_absence",
)
UNOBSERVED_EVIDENCE = (
    "behavior_matrix", "raw_probe_outputs", "process_identity_evidence",
    "close_attempt_and_completion", "independent_cleanup_evidence",
    "listener_cleanup_evidence", "existing_event_metadata_matches",
    "fresh_policy_digest_before", "fresh_policy_digest_after", "postrun_evidence",
)
REQUIRED_GATES = [
    "EXPLICIT_HUMAN_RUNTIME_SCOPE_APPROVAL", "EXACT_OPERATION_PACKAGE_BINDING",
    "FRESH_HOST_AND_GUEST_ISOLATION_GUARDS", "FRESH_PROBE_AND_APPID_IDENTITIES",
    "FRESH_LIVE_SIXKEY_ABSENCE", "INDEPENDENT_HOST_RESCUE_AND_EVIDENCE_CAPTURE",
]


def _reject(label: str) -> None:
    raise ValueError("RUNTIME_REVIEW_" + label)


def _equal(actual: Any, expected: Any, label: str) -> None:
    # Python considers True == 1. Scope values must also preserve JSON types.
    if type(actual) is not type(expected):
        _reject(label + "_TYPE")
    if isinstance(expected, dict):
        if actual.keys() != expected.keys():
            _reject(label + "_FIELDS")
        for key in expected:
            _equal(actual[key], expected[key], label + "." + key)
    elif isinstance(expected, list):
        if len(actual) != len(expected):
            _reject(label + "_COUNT")
        for index, value in enumerate(expected):
            _equal(actual[index], value, label + "." + str(index))
    elif actual != expected:
        _reject(label + "_VALUE")


def _unique_object(pairs: list[tuple[str, Any]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            _reject("DUPLICATE_JSON_KEY:" + key)
        result[key] = value
    return result


def load_json(path: Path) -> Any:
    if path.is_symlink() or not path.is_file():
        _reject("REGULAR_LOCAL_FILE_REQUIRED")
    raw = path.read_bytes()
    if len(raw) > 131072:
        _reject("JSON_TOO_LARGE")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object,
                      parse_constant=lambda value: _reject("NONFINITE_JSON:" + value))


def scope_digest(review: dict) -> str:
    canonical = json.dumps(review, sort_keys=True, ensure_ascii=True,
                           separators=(",", ":"), allow_nan=False).encode("ascii")
    return hashlib.sha256(canonical).hexdigest().upper()


def _identities() -> list[dict]:
    return [
        {"id": "TARGET", "guest_path_template": r"%LOCALAPPDATA%\CNG-A750-ReadOnlyBuild\CNG-LabProbe.exe",
         "exe_sha256": "9503769FCE1E431E0DBA804389A8A734C2FB8C4C259599BDDABD9EE1ED7FB2AF",
         "appid_sha256": "B16C81C7B49386963A655DEA4A6929C88F95833141D0793A7672E0C10983C802", "appid_bytes": 184},
        {"id": "NONTARGET", "guest_path_template": r"%LOCALAPPDATA%\CNG-A750L-NonTarget-L1\CNG-NonTargetProbe.exe",
         "exe_sha256": "E615B3AA76408AD615E067B7185A73AEE75269F51BA77E40F547FFAC1C4836AE",
         "appid_sha256": "8583AF65FC9A0EC6C806A5DC698529B9A1D5DF0D92B2F9DEDF635EC23E5679A2", "appid_bytes": 196},
    ]


def _wfp_scope() -> dict:
    prefix = "a7503220-7a32-4d00-8000-0000000000"
    filters = []
    for suffix, layer, additional in (
        ("11", "V4", ("IP_REMOTE_ADDRESS", "127.0.0.1")),
        ("12", "V4", ("IP_REMOTE_PORT", 7898)),
        ("13", "V4", ("IP_PROTOCOL", 6)),
        ("14", "V6", None),
    ):
        conditions = [{"field": "FWPM_CONDITION_ALE_APP_ID", "match": "FWP_MATCH_EQUAL", "value": "TARGET_APPID"}]
        if additional:
            conditions.append({"field": "FWPM_CONDITION_" + additional[0],
                               "match": "FWP_MATCH_NOT_EQUAL", "value": additional[1]})
        filters.append({"key": prefix + suffix, "layer": "FWPM_LAYER_ALE_AUTH_CONNECT_" + layer,
                        "action": "FWP_ACTION_BLOCK", "flags": 0, "weight_type": "FWP_EMPTY",
                        "conditions": conditions})
    return {"session": "FWPM_SESSION_FLAG_DYNAMIC", "persistent_objects": False,
            "provider_guid": prefix + "01", "sublayer_guid": prefix + "02",
            "sublayer_weight": 256, "filters": filters,
            **{name: None for name in UNOBSERVED_WFP_FIELDS}}


def _traffic_scope() -> dict:
    rows = []
    for phase in PHASES:
        for case, _, _, _, active_target in ENDPOINTS:
            for identity in IDENTITIES:
                rows.append({"invocation_id": phase + "_" + identity + "_" + case,
                             "phase": phase, "identity": identity, "case_id": case,
                             "expected_outcome": active_target if phase == "ACTIVE" and identity == "TARGET" else "PASS_EXPECTED",
                             "run_state": "NOT_RUN", "evidence_state": "NOT_OBSERVED"})
    return {
        "fixed_endpoints": [{"id": name, "transport": transport, "address": address,
                             "port": port, "expected_active_target": expected}
                            for name, transport, address, port, expected in ENDPOINTS],
        "phase_order": list(PHASES), "identity_order": list(IDENTITIES),
        "planned_invocations": rows, "planned_call_count": 30, "actual_call_count": 0,
        "listener_ownership": "EXACT_SELF_IMAGE_PID_CREATION_TIME_AND_ENDPOINT_TABLES",
        "listener_cleanup": "EXACT_PROCESS_EXIT_JOB_EMPTY_AND_ALL_TCP_UDP_ENDPOINT_ROWS",
        "additional_addresses_allowed": False, "external_egress_allowed": False,
    }


def validate_review(review: dict, root: Path = ROOT) -> dict:
    """Reject scope changes and fabricated future observations; read source pins."""
    expected = {
        "schema": "A750P0_V3_RUNTIME_REVIEW_V1",
        "authorization": {"state": "NOT_GRANTED", "decision_token": None,
                          "authorizing_human": None, "approved_scope_digest": None,
                          "automatic_execution_allowed": False},
        "inputs": {"manifest_path": source_review.MANIFEST,
                   "manifest_sha256": source_review.MANIFEST_SHA256,
                   "candidate_path": source_review.CANDIDATE, "input_count": 17,
                   "tracked_writer_barrier_retained": True, "runtime_artifact_identity": None},
        "environment": {
            "vm_id": "4fd64c9b-5e10-401a-a834-d3996200e315",
            "vm_name": "CNG-A7-Disposable-Offline-20261028",
            "baseline_checkpoint_id": "b74326b1-bf1c-4b37-9ecb-f1e7fae35b9f",
            "baseline_checkpoint_name": "A7-Clean-Win11-Offline-Baseline",
            "original_vm_name": "CNG-WFP-Lab",
            "original_checkpoint_id": "ab477f2d-9128-49e1-925b-4986a78e5d5b",
            "expected_guest_computer_name": "DESKTOP-PKUS0NG", "expected_guest_build": 26300,
            "expected_guest_timezone": "China Standard Time",
            "required_host_vm_adapter_count": 0, "required_guest_physical_adapter_count": 0,
            "expected_original_vm_state": "Off", **{name: None for name in FRESH_ENVIRONMENT_FIELDS}},
        "identities": _identities(), "wfp": _wfp_scope(), "traffic": _traffic_scope(),
        "timing": {"per_probe_maximum_ms": 8000, "worker_execution_ms": 50000,
                   "cleanup_reserve_ms": 10000, "requested_active_to_absence_bound_ms": 60000,
                   "hard_deadline_proved": False, "ten_maximum_probe_budgets_fit": False,
                   "admission": "MIN_8000_AND_REMAINING_EXECUTION_BUDGET",
                   "incomplete_calls_remain_incomplete": True},
        "evidence": {"run_state": "NOT_RUN", **{name: None for name in UNOBSERVED_EVIDENCE},
                     "event_collection_or_audit_changes_allowed": False,
                     "independent_pid_attribution_proved": False, "address_mismatch_rule_covered": False,
                     "production_state": "NO_GO", "historical_policy_digest": {
                         "sha256": "5AFC384A8E43B97DD2CBF4B437E5B46EC35575F782EF76AE5ACC5B1A872B2473",
                         "scope": "SIX_POLICY_COLLECTIONS_AND_NETEVENTS_OPTION_FINGERPRINT",
                         "fresh_for_this_run": False, "full_wfp_state_hash": False}},
        "operation_protocol": {"writer_image_name": "CNG-A750P0-Candidate-V3.exe",
                               "arguments": ["--lab-apply"], "environment_name": "CNG_VM_LAB",
                               "environment_value": "I_ACKNOWLEDGE_ISOLATED_VM",
                               "exact_stdin_confirmation": "A750 P0 DRAFT - NOT APPROVED - NO RUN",
                               "build_in_disposable_guest_only": True, "cloud_writer_artifact_reuse_allowed": False,
                               "automatic_snapshot_restore_allowed": False,
                               "unrelated_process_termination_allowed": False,
                               "additional_failure_injection_allowed": False,
                               "operation_kind": 'SINGLE_BEHAVIOR_AND_DYNAMIC_RECOVERY_OBSERVATION',
                               "attempt_count": 1,
                               "automatic_retry_allowed": False,
                               "pinned_msvc_version": '14.44.35207',
                               "pinned_windows_sdk_version": '10.0.26100.0',
                               "build_budget_ms": 180000,
                               "candidate_budget_ms": 210000,
                               "host_operation_budget_ms": 420000,
                               "exact_parent_rescue_budget_ms": 10000,
                               "emergency_poweroff_authorization": 'NOT_GRANTED',
                               "emergency_poweroff_vm_id": '4fd64c9b-5e10-401a-a834-d3996200e315',
                               "emergency_poweroff_trigger": 'UNVERIFIED_CANDIDATE_OR_BUILD_CONTAINMENT',
                               "emergency_poweroff_is_recovery_proof": False,
                               "automatic_vm_restart_allowed": False,
                               "fresh_policy_digest_collection_in_first_run": False,
                               "guest_script_execution_policy": {
                                   "scope": "Process", "temporary_policy": "Bypass",
                                   "applies_to": "SINGLE_GUEST_REMOTING_JOB",
                                   "managed_policy_action": "REJECT_ANY_CONFIGURED",
                                   "restore_previous_process_policy": True,
                                   "verify_effective_policy_after_restore": True,
                                   "persistent_policy_changes_allowed": False,
                                   "driver_invocation_limit": 1},
                               "inline_text_evidence": {
                                   "files": ["candidate.stdout.txt", "candidate.stderr.txt",
                                             "build.stdout.txt", "build.stderr.txt"],
                                   "per_file_max_bytes": 262144, "total_max_bytes": 1048576,
                                   "encoding": "BASE64_RAW_BYTES", "hash_scope": "CAPTURED_BYTES_SHA256",
                                   "oversize_capture": "EXPLICIT_TRUNCATED_PREFIX",
                                   "missing_is_complete": False, "persist_before_emergency_poweroff": True}},
        "readiness": {"state": STATUS, "static_checks_are_runtime_permission": False,
                      "required_before_execution": REQUIRED_GATES, "operation_package_binding": None},
    }
    _equal(review, expected, "SCOPE")
    inputs = source_review.verify_inputs(root)
    if len(inputs) != 17:
        _reject("SOURCE_COUNT")
    # The legacy all-in-one gate remains separate. Static preparation cannot
    # turn it into a runtime authorization or fill its future evidence fields.
    a732 = load_json(root / "a732_wfp_guest_approval_manifest.json")
    _equal(a732["authorization"], {"state": "NOT_GRANTED", "decision_token": None,
                                  "scope_digest": None, "authorizing_human": None,
                                  "explicit_case_by_case_permission": False,
                                  "automatic_execution_allowed": False}, "A732_AUTHORIZATION")
    return {"state": STATUS, "scope_sha256": scope_digest(review),
            "verified_source_inputs": len(inputs), "actual_wfp_calls": 0,
            "runtime_authorized": False, "production_state": "NO_GO"}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--review", type=Path, default=ROOT / REVIEW,
                        help="Local proposal JSON to check; no execution operation exists.")
    args = parser.parse_args()
    result = validate_review(load_json(args.review))
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

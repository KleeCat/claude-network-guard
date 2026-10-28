"""A.7.32 conservative, pure-stdlib, read-only GUEST approval preflight.

This module NEVER grants execution. Even a complete future manifest produces
MANUAL_REVIEW_REQUIRED, not authority for WFP writer/VM/network actions.
It does not call any OS, network, WFP, subprocess, or privileged API.
"""
from __future__ import annotations
import json
import re
from pathlib import Path
from typing import Any

MANIFEST = Path(__file__).with_name("a732_wfp_guest_approval_manifest.json")
SCHEMA = "CNG_A732_GUEST_REVIEW_V1"
STAGE = "A7-01"
DRAFT_STATE = "BLOCKED_PENDING_ENVIRONMENT_AND_EXPLICIT_APPROVAL"
BLOCKED = "BLOCKED_PENDING_PREFLIGHT"
REVIEW = "MANUAL_REVIEW_REQUIRED"
SHA_RE = re.compile(r"^[0-9a-fA-F]{64}$")
GUID_RE = re.compile(r"^[{]?[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}[}]?$")
KEYS = {
    "scope": (
        "guest_id", "guest_image_sha256", "guest_creation_evidence",
        "is_new_disposable_guest", "original_cng_wfp_lab_used",
        "host_or_current_vm_mutation", "real_claude_clash_wsl_or_chatgpt_involved",
        "any_external_egress", "guest_isolation_evidence",
        "independently_accessible_local_console", "tested_stub_executable_sha256",
        "reviewed_wfp_fixture_sha256", "exact_filter_schema_review",
        "expected_test_appids", "planned_scenario"
    ),
    "rollback": (
        "immutable_snapshot_id", "offline_restore_rehearsal_evidence",
        "rescue_console_is_independent", "rollback_requires_guest_network",
        "named_test_provider_guid", "named_test_sublayer_guid",
        "planned_exact_object_manifest", "baseline_guest_wfp_state_hash",
        "recovery_guest_wfp_state_hash", "non_target_stub_baseline_evidence",
        "non_target_stub_recovered_evidence"
    ),
    "evidence": (
        "guest_clock_and_timezone", "baseline_case_evidence",
        "active_filter_readback_evidence",
        "independently_correlated_filter_event_evidence",
        "recovered_case_evidence", "filter_id_expected", "layer_id_expected",
        "generated_traffic_synthetic", "raw_credentials_in_artifacts",
        "real_user_network_metadata_in_artifacts",
        "export_requires_manual_redaction_review",
        "netevents_or_capture_option_changes_allowed"
    ),
    "authorization": (
        "state", "decision_token", "scope_digest", "authorizing_human",
        "explicit_case_by_case_permission", "automatic_execution_allowed"
    ),
}
TOP = {"schema", "stage", "state", *KEYS}
FROZEN_FALSE = (
    ("scope", "original_cng_wfp_lab_used"),
    ("scope", "host_or_current_vm_mutation"),
    ("scope", "real_claude_clash_wsl_or_chatgpt_involved"),
    ("scope", "any_external_egress"),
    ("rollback", "rollback_requires_guest_network"),
    ("evidence", "raw_credentials_in_artifacts"),
    ("evidence", "real_user_network_metadata_in_artifacts"),
    ("evidence", "netevents_or_capture_option_changes_allowed"),
    ("authorization", "explicit_case_by_case_permission"),
    ("authorization", "automatic_execution_allowed"),
)
FROZEN_TRUE = (
    ("evidence", "generated_traffic_synthetic"),
    ("evidence", "export_requires_manual_redaction_review"),
)
REQUIRED_TEXT = (
    ("scope", "guest_id"),
    ("scope", "guest_creation_evidence"),
    ("scope", "guest_isolation_evidence"),
    ("scope", "independently_accessible_local_console"),
    ("scope", "exact_filter_schema_review"),
    ("rollback", "immutable_snapshot_id"),
    ("rollback", "offline_restore_rehearsal_evidence"),
    ("rollback", "non_target_stub_baseline_evidence"),
    ("rollback", "non_target_stub_recovered_evidence"),
    ("evidence", "guest_clock_and_timezone"),
    ("evidence", "baseline_case_evidence"),
    ("evidence", "active_filter_readback_evidence"),
    ("evidence", "independently_correlated_filter_event_evidence"),
    ("evidence", "recovered_case_evidence"),
    ("evidence", "filter_id_expected"),
    ("evidence", "layer_id_expected"),
)
REQUIRED_SHA = (
    ("scope", "guest_image_sha256"),
    ("scope", "tested_stub_executable_sha256"),
    ("scope", "reviewed_wfp_fixture_sha256"),
    ("rollback", "baseline_guest_wfp_state_hash"),
    ("rollback", "recovery_guest_wfp_state_hash"),
)
REQUIRED_GUID = (
    ("rollback", "named_test_provider_guid"),
    ("rollback", "named_test_sublayer_guid"),
)
REQUIRED_TRUE = (
    ("scope", "is_new_disposable_guest"),
    ("rollback", "rescue_console_is_independent"),
)
PROHIBITED_GUEST_NAMES = (
    "CNG-WFP-Lab", "Before-WFP-Lab", "HOST", "user-host",
)
VALID_OBJECT_TYPE = {"provider", "sublayer", "filter"}


def structural_findings(record: Any) -> list[str]:
    """Return named violations; never raise or create a privileged action."""
    errors: list[str] = []
    if not isinstance(record, dict):
        return ["NOT_AN_OBJECT"]
    if set(record) != TOP:
        errors.append("TOP_LEVEL_KEYS_CHANGED")
    if record.get("schema") != SCHEMA:
        errors.append("SCHEMA_CHANGED")
    if record.get("stage") != STAGE:
        errors.append("CASE_OUTSIDE_A7_01")
    if record.get("state") != DRAFT_STATE:
        errors.append("MANIFEST_MUST_REMAIN_UNAPPROVED")
    for section, expected in KEYS.items():
        value = record.get(section)
        if not isinstance(value, dict) or set(value) != set(expected):
            errors.append("SCHEMA_FIELDS_CHANGED_" + section)
    if errors:
        return errors
    auth = record["authorization"]
    if auth != {
        "state": "NOT_GRANTED", "decision_token": None, "scope_digest": None,
        "authorizing_human": None, "explicit_case_by_case_permission": False,
        "automatic_execution_allowed": False
    }:
        errors.append("FORGED_OR_STALE_AUTOMATIC_APPROVAL")
    if record["scope"]["planned_scenario"] != "A7-01-LOOPBACK-FILTER-ATTRIBUTION-ONLY":
        errors.append("UNREVIEWED_TRAFFIC_SCOPE")
    for section, field in FROZEN_FALSE:
        if record[section][field] is not False:
            errors.append("UNSAFE_TRUE_" + section + "_" + field)
    for section, field in FROZEN_TRUE:
        if record[section][field] is not True:
            errors.append("REQUIRED_SAFETY_FLAG_OFF_" + section + "_" + field)
    if record["scope"]["guest_id"] in PROHIBITED_GUEST_NAMES:
        errors.append("ORIGINAL_VM_OR_HOST_CANNOT_BE_TEST_GUEST")
    return errors


def preflight_blockers(record: dict[str, Any]) -> list[str]:
    """A complete fact pack still requires an external, explicit human decision."""
    blocking: list[str] = []
    for section, field in REQUIRED_TEXT:
        value = record[section][field]
        if not isinstance(value, str) or not value.strip():
            blocking.append("MISSING_" + section + "_" + field)
    for section, field in REQUIRED_SHA:
        value = record[section][field]
        if not isinstance(value, str) or SHA_RE.fullmatch(value) is None:
            blocking.append("MISSING_SHA256_" + section + "_" + field)
    for section, field in REQUIRED_GUID:
        value = record[section][field]
        if not isinstance(value, str) or GUID_RE.fullmatch(value) is None:
            blocking.append("MISSING_GUID_" + section + "_" + field)
    for section, field in REQUIRED_TRUE:
        if record[section][field] is not True:
            blocking.append("NOT_VERIFIED_" + section + "_" + field)
    appids = record["scope"]["expected_test_appids"]
    if (not isinstance(appids, list) or not appids or
        not all(isinstance(x, str) and x.startswith("CNG-TEST-") and
                len(x) <= 128 for x in appids) or len(set(appids)) != len(appids)):
        blocking.append("TEST_ONLY_APPIDS_NOT_SPECIFIED")
    objects = record["rollback"]["planned_exact_object_manifest"]
    if (not isinstance(objects, list) or len(objects) < 3 or
            not all(isinstance(o, dict) and set(o) == {"type", "guid"} and
                    o["type"] in VALID_OBJECT_TYPE and
                    isinstance(o["guid"], str) and
                    GUID_RE.fullmatch(o["guid"]) for o in objects) or
            not VALID_OBJECT_TYPE.issubset({o["type"] for o in objects if isinstance(o, dict)})):
        blocking.append("EXACT_WFP_OBJECT_MANIFEST_NOT_COMPLETE")
    if (record["evidence"]["filter_id_expected"] is not None and
        not isinstance(record["evidence"]["filter_id_expected"], str)):
        blocking.append("FILTER_ID_TYPE_INVALID")
    return blocking


def evaluate(record: Any) -> tuple[str, list[str]]:
    errors = structural_findings(record)
    if errors:
        return BLOCKED, errors
    blocks = preflight_blockers(record)
    if blocks:
        return BLOCKED, blocks
    # Deliberately no RUN, APPROVED, GO, WRITER, VM or dispatcher action.
    return REVIEW, ["EXTERNAL_HUMAN_APPROVAL_REQUIRED_AND_NOT_SUPPLIED"]


def load_read_only(path: Path = MANIFEST) -> dict[str, Any]:
    content = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(content, dict):
        raise ValueError("A732_MANIFEST_MUST_BE_JSON_OBJECT")
    return content


def main() -> None:
    state, blocks = evaluate(load_read_only())
    if state != BLOCKED:
        raise RuntimeError("A732_DEFAULT_MANIFEST_MUST_STAY_BLOCKED")
    print("A732_SAFE_DEFAULT_STATUS=" + state)
    print("A732_MISSING_PREFLIGHT_FACTS=" + str(len(blocks)))
    print("A732_HUMAN_REVIEW_NEVER_AUTO_EXECUTION")
    print("A732_NO_WFP_WRITER_VM_NETWORK_HOST_ACTIONS")
    print("A732_PRODUCTION_AUTHORIZED=False")


if __name__ == "__main__":
    main()

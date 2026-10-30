"""Static contracts for the read-only P0G3 Security-log WFP audit observer.

These tests inspect source only. They do not query the Security log, change audit
policy, access a Guest, generate network traffic, or mutate WFP.
"""
from pathlib import Path
import unittest
import hashlib

HERE = Path(__file__).parent
SOURCE = HERE / "wfp_lab" / "A750P0G3-READONLY-SECURITY-WFP-AUDIT-AVAILABILITY.ps1"
BODY = SOURCE.read_text(encoding="utf-8")
OBSERVER_SHA256 = "F765698A754B4126D5DBD3C8284A5064DF59BA840D0FAECEA8EE7EC2BFB0EF3C"
OBSERVER_BYTES = 25251


class A750P0G3ReadOnlySecurityAuditContractTests(unittest.TestCase):
    def test_immutable_observer_source_pin(self):
        raw = SOURCE.read_bytes()
        if OBSERVER_SHA256 != "PENDING":
            self.assertEqual(len(raw), OBSERVER_BYTES)
            self.assertEqual(hashlib.sha256(raw).hexdigest().upper(), OBSERVER_SHA256)

    def test_queries_only_existing_audit_policy_by_stable_subcategory_guid(self):
        self.assertIn("auditpol.exe", BODY)
        self.assertIn("/get /subcategory:$Guid /r", BODY)
        self.assertIn("0CCE9226-69AE-11D9-BED3-505054503030", BODY)
        self.assertIn("0CCE9225-69AE-11D9-BED3-505054503030", BODY)
        self.assertNotIn("auditpol /set", BODY)
        self.assertNotIn("auditpol.exe /set", BODY)

    def test_reads_inclusion_setting_column_not_exclusion_column(self):
        # Microsoft documents auditpol /get /r columns in this order:
        # machine, policy target, subcategory, GUID, inclusion, exclusion.
        self.assertIn("$props.Count -lt 5", BODY)
        self.assertIn("$props[3].Value", BODY)
        self.assertIn("$props[4].Value", BODY)
        self.assertNotIn("$properties[-1].Value", BODY)
        self.assertIn("P0G3_AUDITPOL_REPORT_SCHEMA_INVALID", BODY)
        self.assertIn("P0G3_AUDITPOL_SUBCATEGORY_GUID_MISMATCH", BODY)

    def test_auditpol_csv_parser_is_line_based_and_handles_guest_locale(self):
        self.assertIn("function ConvertFrom-AuditPolicyReport", BODY)
        self.assertIn("$dataLines | ConvertFrom-Csv -Header $headers", BODY)
        self.assertIn("$headerColumns -ge 5 -and $headerColumns -le 7", BODY)
        self.assertIn("$firstDataColumns -lt 5 -or $firstDataColumns -gt 7", BODY)
        self.assertIn("P0G3AuditpolHeaderDelimiter", BODY)
        self.assertIn("P0G3AuditpolDataDelimiter", BODY)
        self.assertIn("P0G3AuditpolFirstDataHasGuid", BODY)
        self.assertIn("P0G3AuditpolHeaderHasNul", BODY)
        self.assertIn("P0G3AuditpolFirstDataLength", BODY)
        self.assertIn("$headerCandidates = @()", BODY)
        self.assertIn("$dataCandidates = @()", BODY)
        self.assertIn("$validPairs = @()", BODY)
        self.assertIn("$selected.HeaderLabel", BODY)
        self.assertIn("$selected.DataLabel", BODY)
        self.assertIn("ConvertFrom-Csv -Header $headers -Delimiter $delimiter", BODY)
        self.assertIn("$script:P0G3AuditpolColumnCount", BODY)
        self.assertIn("'无审核' { return 'NONE' }", BODY)
        self.assertIn("'成功' { return 'SUCCESS' }", BODY)
        self.assertIn("'失败' { return 'FAILURE' }", BODY)
        self.assertIn("'成功と失敗' { return 'SUCCESS_AND_FAILURE' }", BODY)
        self.assertIn("'監査なし' { return 'NONE' }", BODY)
        self.assertIn("[guid]::TryParse", BODY)
        self.assertIn("'UNKNOWN'", BODY)

    def test_single_entry_no_duplicate_fns(self):
        import re
        names = re.findall(r"^function ([A-Za-z0-9-]+) \{", BODY, re.M)
        self.assertEqual(len(names), 5)
        self.assertEqual(len(set(names)), 5)
        self.assertEqual(BODY.count("P0G3_COMPLETED=true"), 1)
        self.assertEqual(BODY.splitlines()[-1], "Invoke-P0G3Observation")

    def test_read_only_failure_reports_only_allowlisted_stage_and_error_code(self):
        for token in (
            "$queryStage = 'CONNECTION_AUDITPOL'",
            "$queryStage = 'PACKET_DROP_AUDITPOL'",
            "$queryStage = 'SECURITY_LOG_METADATA'",
            "$queryStage = 'SECURITY_EVENT_ENUMERATION'",
            "P0G3_FAILURE_STAGE=",
            "P0G3_QUERY_ERROR_CODE=",
            "'UNCLASSIFIED'",
            "'AUDITPOL_CSV_PARSE_FAILED'",
        ):
            with self.subTest(token=token):
                self.assertIn(token, BODY)
        self.assertNotIn("Write-Output ('P0G3_RAW_ERROR=", BODY)
        self.assertIn("$securityLogEnabled = 'UNKNOWN'", BODY)
        self.assertIn("P0G3_EVENT_QUERY_COMPLETED=", BODY)
        self.assertIn("$queryErrorCode = 'UNCLASSIFIED'", BODY)
        self.assertIn("P0G3_ERROR_KIND=", BODY)
        self.assertIn("P0G3_FAILURE_SOURCE_LINE=", BODY)
        self.assertIn("P0G3_ERROR_PARAMETER=", BODY)
        self.assertIn("P0G3_AUDITPOL_OUTPUT_MISSING", BODY)
        self.assertIn("[AllowEmptyString()]", BODY)
        self.assertIn("-not [string]::IsNullOrWhiteSpace([string]$_)", BODY)
        self.assertIn("if ($null -eq $result.Lines)", BODY)
        self.assertIn("P0G3_AUDITPOL_COLUMN_COUNT=", BODY)
        self.assertIn("P0G3_AUDITPOL_DATA_ROWS=", BODY)
        self.assertIn("P0G3_AUDITPOL_HEADER_DELIMITER=", BODY)
        self.assertIn("P0G3_AUDITPOL_DATA_DELIMITER=", BODY)
        self.assertIn("P0G3_AUDITPOL_FIRST_DATA_COLUMNS=", BODY)
        self.assertIn("P0G3_AUDITPOL_HEADER_LENGTH=", BODY)
        self.assertIn("P0G3_AUDITPOL_FIRST_DATA_LENGTH=", BODY)
        self.assertIn("P0G3_AUDITPOL_HEADER_HAS_NUL=", BODY)
        self.assertIn("P0G3_AUDITPOL_DATA_HAS_NUL=", BODY)
        self.assertIn("P0G3_AUDITPOL_FIRST_DATA_HAS_GUID=", BODY)

    def test_reads_only_security_log_wfp_event_ids(self):
        self.assertIn("Get-WinEvent -ListLog 'Security'", BODY)
        self.assertIn("LogName = 'Security'", BODY)
        self.assertIn("Id = $eventIds", BODY)
        for event_id in ("5152", "5153", "5156", "5157"):
            with self.subTest(event_id=event_id):
                self.assertIn("'" + event_id + "'", BODY)

    def test_bounded_window_and_conservative_event_cap(self):
        self.assertIn("$windowSeconds = 1800", BODY)
        self.assertIn("$maxEvents = 128", BODY)
        self.assertIn("$fetchLimit = $maxEvents + 1", BODY)
        self.assertIn("EVENT_CAP_REACHED", BODY)
        self.assertIn("AUDIT_POLICY_STATE_UNKNOWN", BODY)
        self.assertIn("READ_ONLY_QUERY_FAILED", BODY)
        self.assertIn("$truncated = $true", BODY)

    def test_required_typed_fields_and_filter_layer_ids_are_checked(self):
        for field in (
            "ProcessId", "Application", "Direction", "SourceAddress", "SourcePort",
            "DestAddress", "DestPort", "Protocol", "FilterRTID", "LayerName", "LayerRTID",
        ):
            with self.subTest(field=field):
                self.assertIn("'" + field + "'", BODY)
        self.assertIn("P0G3_DROP_EVENTS_WITH_NONZERO_FILTER_AND_LAYER", BODY)
        self.assertIn("P0G3_DROP_EVENTS_WITH_FILTER_ORIGIN", BODY)
        self.assertIn("P0G3_DROP_EVENTS_WITH_INTERFACE_INDEX", BODY)
        self.assertIn("P0G3_DROP_EVENTS_WITH_ORIGIN_AND_IDS", BODY)
        self.assertIn("FilterOrigin", BODY)
        self.assertIn("InterfaceIndex", BODY)
        self.assertIn("Test-NonZeroUInt64", BODY)
        self.assertIn("$event.TimeCreated -is [DateTime]", BODY)

    def test_no_policy_or_wfp_mutation_or_network_probe_apis(self):
        forbidden = (
            "auditpol /set", "auditpol.exe /set", "Set-Acl", "wevtutil sl",
            "Clear-EventLog", "Remove-EventLog", "Set-WinEvent",
            "FwpmEngineSetOption0", "FwpmProviderAdd0", "FwpmSubLayerAdd0",
            "FwpmFilterAdd0", "FwpmFilterDeleteByKey0", "FwpmTransactionBegin0",
            "WSAStartup", "WinHttpOpen", "InternetOpen", "Start-Process",
        )
        for token in forbidden:
            with self.subTest(token=token):
                self.assertNotIn(token, BODY)

    def test_only_aggregate_redacted_output_and_no_attribution_claim(self):
        for token in (
            "P0G3_RAW_EVENT_FIELDS_EXPORTED=false",
            "P0G3_AUDIT_POLICY_CHANGED=false",
            "P0G3_SECURITY_LOG_WRITES=0",
            "P0G3_WFP_POLICY_WRITES=0",
            "P0G3_WFP_OPTION_WRITES=0",
            "P0G3_NETWORK_PROBES=0",
            "P0G3_ATTRIBUTION_PROVED=false",
            "NO_USABLE_EXISTING_AUDIT_EVENTS",
            "AVAILABLE_FOR_FUTURE_CASE_REVIEW",
            "UNAVAILABLE_OR_INCONCLUSIVE",
        ):
            with self.subTest(token=token):
                self.assertIn(token, BODY)
        self.assertNotIn("Write-Output ('P0G3_APPLICATION=", BODY)
        self.assertNotIn("Write-Output ('P0G3_SOURCE_ADDRESS=", BODY)
        self.assertNotIn("Write-Output ('P0G3_FILTER_RUNTIME_ID=", BODY)


if __name__ == "__main__":
    unittest.main()

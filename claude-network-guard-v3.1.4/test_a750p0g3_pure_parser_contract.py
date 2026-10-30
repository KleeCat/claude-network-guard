"""P0G3 pure parser source contract: no Guest/audit/network activity."""
from pathlib import Path
import unittest
P = Path(__file__).with_name("wfp_lab")/"A750P0G3-READONLY-SECURITY-WFP-AUDIT-AVAILABILITY.ps1"
S = P.read_text(encoding="utf-8")
class P0G3PureParserContract(unittest.TestCase):
    def test_parser_blocks_duplicate_and_missing_guid(self):
        for token in ("P0G3_AUDITPOL_DUPLICATE_SUBCATEGORY", "P0G3_AUDITPOL_SUBCATEGORY_NOT_FOUND", "[guid]::TryParse", "$props[4].Value"):
            self.assertIn(token,S)
    def test_nothing_executed_by_unit_tests(self):
        self.assertIn("function Invoke-P0G3Observation",S)
        self.assertEqual(S.count("Invoke-P0G3Observation\n"),1)
    def test_strict_typed_event_fields(self):
        for token in ("[uint64]::TryParse", "[Net.IPAddress]::TryParse", "[uint32]::TryParse", "P0G3_QUERY_ERROR_CODE", "P0G3_SECURITY_LOG_METADATA_READ"):
            self.assertIn(token,S)
if __name__=="__main__":
    unittest.main()

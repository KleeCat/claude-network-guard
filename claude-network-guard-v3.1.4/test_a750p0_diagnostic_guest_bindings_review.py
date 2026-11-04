import copy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import a750p0_diagnostic_guest_bindings_review as b


class BindingsTests(unittest.TestCase):
    nonce = "0123456789abcdef" * 2

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.manifest = {"Files": []}
        self.review = dict(schema="CNG_A750P0_DIAGNOSTIC_GUEST_STATIC_REVIEW_V1", run_nonce=self.nonce,
                           application_objects_passed=3, pe_imports_passed=3, tools_executed=False,
                           guest_accessed_by_reviewer=False, wfp_or_audit_changed_by_reviewer=False,
                           production_authorized=False, source_review_sha256="F" * 64, images=[])
        for i, (_, name) in enumerate(b.ROLES):
            path = "C:\\Users\\猫猫\\AppData\\Local\\CNG-A750P0-Diagnostic-Preparation-" + self.nonce + "\\build\\" + name
            self.manifest["Files"].append(dict(Name=name, GuestPath=path, Bytes=4096+i, Sha256=str(i+1)*64))
            self.review["images"].append(dict(name=name, bytes=4096+i, sha256=str(i+1)*64))
        (self.root / "export-manifest.json").write_bytes(b.canonical_json(self.manifest))
        self.request = self.make_request()
        self.response = {"Schema": b.RESPONSE_SCHEMA,
                         **{k: self.request[k] for k in ("RunNonce", "ExportManifestSha256", "StaticReviewSha256", "SourceReviewSha256")},
                         "RequestSha256": b.digest(b.canonical_json(self.request)), "Success": True,
                         "GuestGuardsPassed": True, "PrimaryError": None, "ProductionAuthorized": False,
                         "ApplicationIdQueryCount": 2, "WfpEngineOpenCount": 0, "WfpChangeCount": 0, "ToolExecutionCount": 0,
                         "Probes": [dict(row, AppIdBytes=200+i*2, AppIdSha256=str(i+3)*64, ApiStatus=0)
                                    for i, row in enumerate(self.request["Probes"])]}

    def make_request(self):
        with patch.object(b.artifacts, "verify", return_value=self.review) as verify, \
                patch.object(b.artifacts, "load_bound_artifacts", return_value=(self.manifest, {})):
            result = b.make_request(self.root, self.nonce)
            verify.assert_called_once_with(self.root, self.nonce)
            return result

    def assert_bad_response(self, changes, code):
        for key, value in changes:
            response = copy.deepcopy(self.response)
            response[key] = value
            with self.subTest(key=key, value=value), self.assertRaisesRegex(ValueError, code):
                b.generate_header(self.request, response)

    def test_header_uses_guest_only_identities_and_unicode_escape(self):
        header = b.generate_header(self.request, self.response)
        self.assertIn('kTargetSha256[] = "' + "1"*64 + '"', header)
        self.assertIn('kNonTargetAppIdSha256[] = "' + "4"*64 + '"', header)
        self.assertIn('kTargetAppIdBytes = 200u;', header)
        self.assertIn('kNonTargetAppIdBytes = 202u;', header)
        self.assertIn(r'C:\\Users\\\u732B\u732B\\AppData', header)
        self.assertTrue(header.isascii())

    def test_real_static_reviewer_failure_cannot_be_bypassed(self):
        with patch.object(b.artifacts, "verify", side_effect=ValueError("COFF_REJECTED")), \
                patch.object(b.artifacts, "load_bound_artifacts") as load:
            with self.assertRaisesRegex(ValueError, "COFF_REJECTED"):
                b.make_request(self.root, self.nonce)
            load.assert_not_called()

    def test_static_review_requires_exact_claims(self):
        for key, value in (("application_objects_passed", True), ("application_objects_passed", 2),
                           ("pe_imports_passed", 0), ("tools_executed", 0), ("production_authorized", True)):
            old = self.review[key]
            self.review[key] = value
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "STATIC_REVIEW_REQUIRED"):
                self.make_request()
            self.review[key] = old

    def test_static_image_must_match_export_identity(self):
        self.review["images"][0]["sha256"] = "9"*64
        with self.assertRaisesRegex(ValueError, "STATIC_IMAGE_MISMATCH"):
            self.make_request()

    def test_manifest_hash_binds_exact_raw_bytes(self):
        original = self.request["ExportManifestSha256"]
        path = self.root / "export-manifest.json"
        path.write_bytes(b" \n" + path.read_bytes())
        self.assertNotEqual(self.make_request()["ExportManifestSha256"], original)

    def test_nonce_and_both_review_digests_must_match(self):
        self.assert_bad_response([(k, "0"*64) for k in ("StaticReviewSha256", "ExportManifestSha256", "SourceReviewSha256", "RequestSha256")]
                                 + [("RunNonce", "f"*32)], "RESPONSE_BINDING")

    def test_failed_partial_extra_or_overclaimed_result_rejected(self):
        self.assert_bad_response([("Success", False), ("PrimaryError", "API_FAILED"), ("GuestGuardsPassed", False),
                                  ("ProductionAuthorized", 0), ("Probes", []), ("extra", 1)], "RESPONSE_BINDING")

    def test_query_write_and_execution_counts_have_exact_integer_type(self):
        self.assert_bad_response([(key, value) for key in ("ApplicationIdQueryCount", "WfpEngineOpenCount", "WfpChangeCount", "ToolExecutionCount")
                                  for value in (True, 1.0, -1, 17)], "RESPONSE_COUNTS")

    def test_probe_path_role_hash_length_and_api_status_match(self):
        changes = [("Role", "NonTarget"), ("Path", self.request["Probes"][1]["Path"]), ("Bytes", True),
                   ("Bytes", 4097), ("Sha256", "0"*64), ("ApiStatus", 5), ("ApiStatus", False)]
        for key, value in changes:
            response = copy.deepcopy(self.response)
            response["Probes"][0][key] = value
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "RESPONSE_PROBE"):
                b.generate_header(self.request, response)
        response = copy.deepcopy(self.response)
        response["Probes"].reverse()
        with self.assertRaisesRegex(ValueError, "RESPONSE_PROBE"):
            b.generate_header(self.request, response)

    def test_appid_length_hash_and_no_raw_data(self):
        changes = [("AppIdBytes", 0), ("AppIdBytes", True), ("AppIdBytes", 201), ("AppIdBytes", 8194),
                   ("AppIdBytes", 200.0), ("AppIdSha256", "a"*64), ("AppIdSha256", "3"*63), ("RawAppId", "secret")]
        for key, value in changes:
            response = copy.deepcopy(self.response)
            response["Probes"][0][key] = value
            with self.subTest(key=key, value=value), self.assertRaisesRegex(ValueError, "RESPONSE_PROBE"):
                b.generate_header(self.request, response)

    def test_distinct_appids_are_required(self):
        response = copy.deepcopy(self.response)
        response["Probes"][1]["AppIdSha256"] = response["Probes"][0]["AppIdSha256"]
        with self.assertRaisesRegex(ValueError, "DISTINCT_IDENTITIES"):
            b.generate_header(self.request, response)

    def test_paths_reject_nonce_switch_alias_ads_control_or_injection(self):
        original = self.request["Probes"][0]["Path"]
        invalid = [original.replace(self.nonce, "f"*32), original.replace("C:", "D:"), original + ":stream",
                   original.replace("\\build\\", "\\..\\build\\"), original.replace("\\build\\", "/build/"),
                   original.replace("C:\\", "\\\\server\\")]
        invalid += [original.replace("猫猫", name) for name in ("cat.", "cat ", "cat\nname", 'cat"name', "cat%name")]
        for path in invalid:
            request = copy.deepcopy(self.request)
            request["Probes"][0]["Path"] = path
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, "GUEST_PATH"):
                b.validate_request(request)

    def test_mixed_profile_roots_rejected(self):
        request = copy.deepcopy(self.request)
        request["Probes"][1]["Path"] = request["Probes"][1]["Path"].replace("猫猫", "Other")
        with self.assertRaisesRegex(ValueError, "DISTINCT_PROBES"):
            b.validate_request(request)

    def test_request_shape_nonce_hash_and_probe_types(self):
        for key, value in (("RunNonce", "A"*32), ("StaticReviewSha256", "0"*63), ("Probes", {}), ("extra", None)):
            request = copy.deepcopy(self.request)
            request[key] = value
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "REQUEST_BINDING"):
                b.validate_request(request)
        for key, value in (("Bytes", True), ("Bytes", 0), ("Bytes", 2097153), ("Role", "Target2"), ("Sha256", "a"*64), ("extra", 0)):
            request = copy.deepcopy(self.request)
            request["Probes"][0][key] = value
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "REQUEST_PROBE"):
                b.validate_request(request)

    def test_duplicate_keys_shape_and_json_size(self):
        for raw in (b'{"key":1,"key":2}', b'{"nested":{"key":1,"key":2}}'):
            with self.assertRaisesRegex(ValueError, "DUPLICATE_JSON_KEY"):
                b.read_json(raw)
        for raw in (b"", b" "*16385):
            with self.assertRaisesRegex(ValueError, "JSON_SIZE"):
                b.read_json(raw)
        with self.assertRaisesRegex(ValueError, "JSON_SHAPE"):
            b.read_json(b"[]")

    def test_output_never_overwrites_or_follows_symlink(self):
        path = self.root / "bindings.hpp"
        b.write_new(path, b"first")
        with self.assertRaises(FileExistsError):
            b.write_new(path, b"second")
        link = self.root / "link.hpp"
        link.symlink_to(path)
        with self.assertRaisesRegex(ValueError, "REPARSE"):
            b.write_new(link, b"third")
        self.assertEqual(path.read_bytes(), b"first")

    def test_cpp_unicode_escapes_are_fixed_width(self):
        self.assertEqual(b.cpp_wide('C:\\猫A"x'), r'L"C:\\\u732BA\"x"')
        self.assertEqual(b.cpp_wide("😀f"), r'L"\U0001F600f"')
        with self.assertRaisesRegex(ValueError, "UNPAIRED_SURROGATE"):
            b.cpp_wide("\ud800")


if __name__ == "__main__":
    unittest.main()

"""Fabricated COFF bytes only: no compiler, Windows, process or network calls."""
import hashlib
import json
import struct
import unittest

import a750p0_diagnostic_coff_review as review


def coff(symbols=None, *, section_name=".text", data=b"\xc3", relocations=(), lines=(),
         section_flags=0x60500020, long_names=False):
    """Build one ordinary section, preserving explicit raw auxiliary records."""
    symbols = [{"name": "main", "section": 1}, {"name": "__security_check_cookie"}] if symbols is None else symbols
    strings = bytearray(b"\0" * 4)

    def name(value, section=False):
        encoded = value.encode("ascii")
        if len(encoded) <= 8 and not long_names:
            return encoded.ljust(8, b"\0")
        pointer = len(strings)
        strings.extend(encoded + b"\0")
        return (b"/" + str(pointer).encode()).ljust(8, b"\0") if section else struct.pack("<II", 0, pointer)

    section_encoded = name(section_name, True)
    records = bytearray()
    for symbol in symbols:
        auxiliary = symbol.get("aux", ())
        records.extend(struct.pack("<8sIhHBB", name(symbol["name"]), symbol.get("value", 0),
                                   symbol.get("section", 0), symbol.get("type", 0),
                                   symbol.get("storage", 2), len(auxiliary)))
        for record in auxiliary:
            if len(record) != 18:
                raise AssertionError("auxiliary fixture must be exactly 18 bytes")
            records.extend(record)
    struct.pack_into("<I", strings, 0, len(strings))
    data_pointer = 60 if data else 0
    relocation_pointer = 60 + len(data) if relocations else 0
    relocation_bytes = b"".join(struct.pack("<IIH", *item) for item in relocations)
    line_pointer = 60 + len(data) + len(relocation_bytes) if lines else 0
    line_bytes = b"".join(struct.pack("<IH", *item) for item in lines)
    symbol_pointer = 60 + len(data) + len(relocation_bytes) + len(line_bytes)
    header = struct.pack("<HHIIIHH", 0x8664, 1, 0, symbol_pointer, len(records) // 18, 0, 0)
    section = struct.pack("<8sIIIIIIHHI", section_encoded, 0, 0, len(data), data_pointer,
                          relocation_pointer, line_pointer, len(relocations), len(lines), section_flags)
    return header + section + data + relocation_bytes + line_bytes + records + bytes(strings)


def changed(raw, offset, fmt, *values):
    result = bytearray(raw)
    struct.pack_into(fmt, result, offset, *values)
    return bytes(result)


def section_aux(length=1, relocations=0, lines=0, associated=0, selection=0):
    return struct.pack("<IHHIHBBH", length, relocations, lines, 0, associated, selection, 0, 0)


class DiagnosticCoffReviewTests(unittest.TestCase):
    def test_receipt_is_deterministic_and_json_friendly(self):
        raw = coff()
        result = review.verify_payload_object(raw)
        self.assertEqual(result, review.verify_payload_object(raw))
        self.assertEqual(json.loads(json.dumps(result, sort_keys=True)), result)
        self.assertEqual(result["objectSHA256"], hashlib.sha256(raw).hexdigest().upper())
        self.assertEqual(result["bytes"], len(raw))
        self.assertEqual(result["machine"], "AMD64")
        self.assertEqual(result["machineCode"], 0x8664)
        self.assertEqual(result["symbolCount"], 2)
        self.assertEqual(result["primarySymbolCount"], 2)
        self.assertEqual(result["auxiliarySymbolCount"], 0)
        self.assertEqual(result["undefinedExternalSymbolCount"], 1)
        self.assertEqual(result["undefinedExternalSymbols"], ["__security_check_cookie"])

    def test_short_full_width_long_and_long_section_names(self):
        for name in ("puts", "eightchr", "__imp_GetExtendedTcpTable", "?fabricated@@YAXXZ"):
            for long_names in (False, True):
                with self.subTest(name=name, long_names=long_names):
                    result = review.verify_payload_object(coff([{"name": name}],
                        section_name=".fabricated$long", long_names=long_names))
                    self.assertEqual(result["undefinedExternalSymbols"], [name])

    def test_all_undefined_externals_are_counted_and_sorted(self):
        result = review.verify_payload_object(coff([
            {"name": "zeta"}, {"name": "__imp_GetTickCount64"}, {"name": "alpha"},
            {"name": "local", "storage": 3, "section": 1},
            {"name": "defined", "section": 1}, {"name": "common", "value": 4}]))
        self.assertEqual(result["undefinedExternalSymbolCount"], 4)
        self.assertEqual(result["undefinedExternalSymbols"], ["__imp_GetTickCount64", "alpha", "common", "zeta"])
        self.assertEqual(result["normalizedUndefinedExternalSymbols"], ["GetTickCount64", "alpha", "common", "zeta"])

    def test_security_cookie_and_safe_import_thunks_are_allowed(self):
        for name in ("__security_check_cookie", "__security_cookie", "__imp_ExitProcess",
                     "__imp_GetCurrentProcessId", "__imp_InitializeCriticalSectionEx", "__CxxFrameHandler4"):
            with self.subTest(name=name):
                review.verify_payload_object(coff([{"name": name}]))

    def test_forbidden_api_families_and_direct_process_termination_are_rejected(self):
        for name in ("FwpmEngineOpen0", "FwpsCalloutRegister0", "AuditSetSystemPolicy", "RegOpenKeyExW",
                     "RegisterWaitForSingleObject", "WinHttpOpen", "InternetOpenW", "URLDownloadToFileW",
                     "ShellExecuteExW", "WinExec", "CreateProcessW", "CreateServiceW", "OpenSCManagerW",
                     "OpenServiceW", "StartServiceW", "ControlService", "DeleteService", "ChangeServiceConfigW",
                     "TerminateProcess", "OpenProcess", "DuplicateHandle", "CreateRemoteThreadEx",
                     "NtCreateThreadEx", "RtlCreateUserThread"):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "FORBIDDEN_SYMBOL:" + name):
                review.verify_payload_object(coff([{"name": name}]))

    def test_import_thunks_case_and_x86_spelling_cannot_hide_forbidden_symbols(self):
        for name in ("__imp_TerminateProcess", "_TerminateProcess@8", "__imp__TerminateProcess@8",
                     "@TerminateProcess@8", "__imp_@TerminateProcess@8", "__IMP_tErMiNaTePrOcEsS",
                     "__imp_CreateProcessW", "__imp__RegSetValueExW@24"):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "FORBIDDEN_SYMBOL"):
                review.verify_payload_object(coff([{"name": name}]))

    def test_defined_nonexternal_and_absolute_symbols_cannot_hide_forbidden_names(self):
        for storage, section in ((2, 1), (3, 1), (3, -1), (6, 1), (0, 0)):
            with self.subTest(storage=storage, section=section), self.assertRaisesRegex(ValueError, "FORBIDDEN_SYMBOL"):
                review.verify_payload_object(coff([{"name": "__imp_TerminateProcess", "storage": storage,
                                                   "section": section}]))

    def test_file_section_and_function_auxiliaries_validate(self):
        symbols = [
            {"name": ".file", "section": -2, "storage": 103, "aux": [b"fabricated.cpp\0\0\0\0"]},
            {"name": ".text", "section": 1, "storage": 3, "aux": [section_aux()]},
            {"name": "main", "section": 1, "type": 0x20, "aux": [struct.pack("<IIIIH", 0, 1, 0, 0, 0)]},
            {"name": "__security_check_cookie"},
        ]
        result = review.verify_payload_object(coff(symbols))
        self.assertEqual(result["symbolCount"], 7)
        self.assertEqual(result["primarySymbolCount"], 4)
        self.assertEqual(result["auxiliarySymbolCount"], 3)

    def test_multi_record_filename_and_comdat_auxiliary_validate(self):
        filename = b"fabricated-long-filename.cpp".ljust(36, b"\0")
        symbols = [{"name": ".file", "section": -2, "storage": 103, "aux": [filename[:18], filename[18:]]},
                   {"name": ".text", "section": 1, "storage": 3,
                    "aux": [section_aux(associated=1, selection=5)]}]
        result = review.verify_payload_object(coff(symbols))
        self.assertEqual(result["auxiliarySymbolCount"], 3)

    def test_weak_external_auxiliary_and_real_relocation_validate(self):
        symbols = [{"name": "weak", "storage": 105, "aux": [struct.pack("<II10x", 2, 3)]},
                   {"name": "fallback"}]
        result = review.verify_payload_object(coff(symbols, relocations=[(0, 0, 4)]))
        self.assertEqual(result["undefinedExternalSymbols"], ["fallback", "weak"])

    def test_weak_external_function_type_is_preserved_and_other_types_rejected(self):
        symbols = [{"name": "weak_function", "storage": 105, "type": 0x20,
                    "aux": [struct.pack("<II10x", 2, 3)]}, {"name": "fallback"}]
        result = review.verify_payload_object(coff(symbols, relocations=[(0, 0, 4)]))
        self.assertEqual(result["undefinedExternalSymbols"], ["fallback", "weak_function"])
        symbols[0]["type"] = 0x10
        with self.assertRaisesRegex(ValueError,
                "WEAK_AUXILIARY_SHAPE:weak_function:section=0:value=0:type=16:storage=105:aux=1:raw="):
            review.verify_payload_object(coff(symbols))

    def test_function_marker_and_line_table_validate(self):
        symbols = [{"name": ".bf", "section": 1, "storage": 101,
                    "aux": [struct.pack("<IH6xIH", 0, 1, 0, 0)]}, {"name": "main", "section": 1}]
        review.verify_payload_object(coff(symbols, lines=[(0, 0), (0, 1)]))

    def test_forbidden_long_name_record_cannot_be_disguised_as_auxiliary(self):
        # The long-name symbol's string-table offset remains valid when its row
        # is hidden behind the preceding primary symbol's forged aux count.
        raw = coff([{"name": "safe", "section": 1}, {"name": "__imp_TerminateProcess"}])
        pointer = struct.unpack_from("<I", raw, 8)[0]
        raw = changed(raw, pointer + 17, "<B", 1)
        with self.assertRaisesRegex(ValueError, "FORBIDDEN_SYMBOL:__imp_TerminateProcess"):
            review.verify_payload_object(raw)

    def test_forbidden_short_name_and_text_cannot_be_disguised_as_auxiliary(self):
        for auxiliary in (struct.pack("<8sIhHBB", b"AuditX\0\0", 0, 0, 0, 2, 0),
                          b"TerminateProcess\0\0"):
            raw = coff([{"name": "safe", "section": 1, "aux": [auxiliary]}])
            with self.subTest(auxiliary=auxiliary), self.assertRaisesRegex(ValueError, "FORBIDDEN_SYMBOL"):
                review.verify_payload_object(raw)

    def test_auxiliary_count_and_unsupported_auxiliary_shape_are_rejected(self):
        raw = coff([{"name": "safe"}])
        pointer = struct.unpack_from("<I", raw, 8)[0]
        with self.assertRaisesRegex(ValueError, "AUXILIARY_COUNT"):
            review.verify_payload_object(changed(raw, pointer + 17, "<B", 1))
        with self.assertRaisesRegex(ValueError, "UNSUPPORTED_AUXILIARY_SHAPE"):
            review.verify_payload_object(coff([{"name": "safe", "aux": [b"\0" * 18]}]))

    def test_malformed_auxiliary_records_are_rejected(self):
        cases = [
            {"name": ".file", "section": -2, "storage": 103, "aux": [b"a\0b".ljust(18, b"\0")]},
            {"name": ".file", "section": -2, "storage": 103},
            {"name": ".text", "section": 1, "storage": 3, "aux": [section_aux(length=2)]},
            {"name": ".text", "section": 1, "storage": 3, "aux": [section_aux(selection=8)]},
            {"name": "weak", "storage": 105, "aux": [struct.pack("<II10x", 0, 0)]},
            {"name": "weak", "storage": 105},
            {"name": "main", "section": 1, "type": 0x20, "aux": [struct.pack("<IIIIH", 0, 2, 0, 0, 0)]},
        ]
        for symbol in cases:
            with self.subTest(symbol=symbol), self.assertRaisesRegex(ValueError, "AUXILIARY_SHAPE"):
                review.verify_payload_object(coff([symbol]))

    def test_auxiliary_reference_must_point_to_a_primary_symbol(self):
        for target in (1, 3, 0xffffffff):
            raw = coff([{"name": "weak", "storage": 105, "aux": [struct.pack("<II10x", target, 3)]},
                        {"name": "fallback"}])
            with self.subTest(target=target), self.assertRaisesRegex(ValueError, "AUXILIARY_SYMBOL_REFERENCE"):
                review.verify_payload_object(raw)

    def test_relocations_must_reference_primary_symbols_within_the_section(self):
        symbols = [{"name": ".text", "section": 1, "storage": 3,
                    "aux": [section_aux(relocations=1)]}, {"name": "safe"}]
        for relocation in ((0, 1, 4), (0, 3, 4), (1, 2, 4)):
            with self.subTest(relocation=relocation), self.assertRaisesRegex(ValueError, "RELOCATION_SYMBOL_REFERENCE"):
                review.verify_payload_object(coff(symbols, relocations=[relocation]))

    def test_line_records_must_reference_primary_symbols(self):
        with self.assertRaisesRegex(ValueError, "LINE_SYMBOL_REFERENCE"):
            review.verify_payload_object(coff([{"name": "safe"}], lines=[(7, 0)]))

    def test_empty_symbol_table_and_missing_symbol_pointer_are_rejected(self):
        for raw in (coff([]), changed(coff(), 8, "<I", 0), changed(coff(), 12, "<I", 0)):
            with self.assertRaisesRegex(ValueError, "SYMBOL_TABLE_REQUIRED"):
                review.verify_payload_object(raw)

    def test_every_truncation_of_a_valid_object_is_rejected(self):
        raw = coff()
        for end in range(len(raw)):
            with self.subTest(end=end), self.assertRaises(ValueError):
                review.verify_payload_object(raw[:end])

    def test_section_and_symbol_table_count_truncation_are_rejected(self):
        for raw in (changed(coff(), 2, "<H", 20), changed(coff(), 12, "<I", 0xffffffff),
                    changed(coff(), 8, "<I", 0xfffffff0)):
            with self.assertRaises(ValueError):
                review.verify_payload_object(raw)

    def test_invalid_long_symbol_name_offsets_are_rejected(self):
        raw = coff([{"name": "a_long_name_for_fixture"}])
        pointer = struct.unpack_from("<I", raw, 8)[0]
        for offset in (0, 3, len(raw), 0xffffffff):
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "LONG_NAME_BOUNDS"):
                review.verify_payload_object(changed(raw, pointer + 4, "<I", offset))

    def test_invalid_section_long_name_offsets_and_syntax_are_rejected(self):
        raw = coff(section_name=".long_fixture_section")
        for value in (b"/3\0\0\0\0\0\0", b"/9999999", b"/+4\0\0\0\0\0", b"//AAAAAA"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                review.verify_payload_object(changed(raw, 20, "<8s", value))

    def test_string_table_lengths_trailing_bytes_and_missing_nul_are_rejected(self):
        raw = coff()
        pointer, count = struct.unpack_from("<II", raw, 8)
        end = pointer + count * 18
        for malformed in (changed(raw, end, "<I", 3), changed(raw, end, "<I", 0xffffffff),
                          raw + b"x", raw[:-1] + b"x"):
            with self.assertRaisesRegex(ValueError, "STRING_TABLE"):
                review.verify_payload_object(malformed)

    def test_short_symbol_padding_empty_names_and_nonascii_are_rejected(self):
        raw = coff([{"name": "safe"}])
        pointer = struct.unpack_from("<I", raw, 8)[0]
        for value in (b"a\0b\0\0\0\0\0", b"\0" * 8, b"a\xff\0\0\0\0\0\0"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                review.verify_payload_object(changed(raw, pointer, "<8s", value))

    def test_pe_bigobj_ltcg_and_wrong_machine_are_rejected(self):
        for raw in (b"MZ" + b"\0" * 128, b"PE\0\0" + b"\0" * 128,
                    b"\0\0\xff\xff" + b"\0" * 128, b"\0\0\xff\xff\0\0\x64\x86" + b"\0" * 128,
                    changed(coff(), 0, "<H", 0x14c), changed(coff(), 0, "<H", 0xaa64)):
            with self.subTest(prefix=raw[:8]), self.assertRaises(ValueError):
                review.verify_payload_object(raw)

    def test_nonbyte_inputs_optional_headers_stripped_objects_and_invalid_sections_are_rejected(self):
        for raw in (None, bytearray(coff()), changed(coff(), 16, "<H", 1), changed(coff(), 18, "<H", 8),
                    changed(coff(), 2, "<H", 0), changed(coff(), 28, "<I", 1)):
            with self.subTest(raw_type=type(raw)), self.assertRaises(ValueError):
                review.verify_payload_object(raw)

    def test_section_raw_relocation_and_line_table_bounds_are_checked(self):
        raw = coff()
        for offset, fmt, value in ((40, "<I", 1), (36, "<I", 0xffffffff), (44, "<I", 60),
                                   (52, "<H", 1), (48, "<I", 60), (54, "<H", 1)):
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                review.verify_payload_object(changed(raw, offset, fmt, value))

    def test_overlapping_section_and_relocation_tables_are_rejected(self):
        raw = coff([{"name": "safe"}], data=b"\0" * 10, relocations=[(0, 0, 4)])
        with self.assertRaisesRegex(ValueError, "OVERLAPPING_TABLES"):
            review.verify_payload_object(changed(raw, 44, "<I", 60))

    def test_relocation_overflow_header_is_strict(self):
        for raw in (changed(coff(), 56, "<I", 0x61500020),
                    changed(coff(), 52, "<H", 0xffff)):
            with self.assertRaisesRegex(ValueError, "RELOCATION"):
                review.verify_payload_object(raw)

    def test_standard_extended_relocation_count_validates(self):
        ordinary = coff([{"name": "safe"}], relocations=[(0, 0, 4)])
        pointer = struct.unpack_from("<I", ordinary, 8)[0]
        relocations = struct.pack("<IIH", 65536, 0, 0) + struct.pack("<IIH", 0, 0, 4) * 65535
        raw = ordinary[:61] + relocations + ordinary[pointer:]
        raw = changed(raw, 8, "<I", 61 + len(relocations))
        raw = changed(raw, 52, "<H", 0xffff)
        raw = changed(raw, 56, "<I", 0x61500020)
        self.assertEqual(review.verify_payload_object(raw)["undefinedExternalSymbolCount"], 1)

    def test_uninitialized_data_without_raw_bytes_validates(self):
        raw = coff([{"name": "safe"}], data=b"", section_flags=0xc0500080)
        raw = changed(raw, 36, "<I", 16)
        review.verify_payload_object(raw)
        with self.assertRaisesRegex(ValueError, "SECTION_DATA_MISSING"):
            review.verify_payload_object(changed(raw, 56, "<I", 0x60500020))

    def test_empty_section_may_have_a_bounded_nonzero_raw_pointer(self):
        raw = coff([{"name": "safe"}], data=b"")
        review.verify_payload_object(changed(raw, 40, "<I", 60))
        for pointer in (1, len(raw), 0xffffffff):
            with self.subTest(pointer=pointer), self.assertRaisesRegex(ValueError, "SECTION_DATA_BOUNDS"):
                review.verify_payload_object(changed(raw, 40, "<I", pointer))


if __name__ == "__main__":
    unittest.main()

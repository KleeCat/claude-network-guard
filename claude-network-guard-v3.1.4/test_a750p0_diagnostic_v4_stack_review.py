"""Fabricated ordinary COFF/PE tests. No native image is loaded or executed."""
import struct
import unittest
import a750p0_diagnostic_v4_stack_review as review

NAMES = {
    "main": "wmain", "pipeline": "??$RunThreePhaseObservations@VV4Backend@Fake@@",
    "preflight": "?Preflight@V4Backend@Fake@@", "endpoint": "?ObserveEndpointSnapshot@V4Backend@Fake@@",
    "phase": "?RunPhase@V4Backend@Fake@@", "recovery": "?ObserveRecovery@V4Backend@Fake@@",
    "events": "?ObserveEvents@V4Backend@Fake@@", "native_run": "??$Run@UV4Payload@Fake@@",
    "verify_image": "?VerifyImage@native@p0@cng@@Fake@@", "own_image": "?OwnExe@native@p0@cng@@Fake@@",
    "local_appdata": "?LocalAppDataBase@Fake@@",
}
EDGES = {"main": ("pipeline", "events", "local_appdata"), "pipeline": ("preflight", "phase", "recovery"),
         "preflight": ("endpoint",), "endpoint": ("native_run",), "phase": ("native_run",),
         "recovery": ("native_run",), "events": ("native_run",),
         "native_run": ("verify_image", "own_image"), "verify_image": ("own_image",)}


def pe(reserve=review.EXPECTED_STACK_RESERVE):
    raw = bytearray(64 + 24 + 112)
    raw[:2] = b"MZ"
    struct.pack_into("<I", raw, 60, 64)
    raw[64:68] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", raw, 68, 0x8664, 1, 0, 0, 0, 112, 2)
    struct.pack_into("<H", raw, 88, 0x20B)
    struct.pack_into("<Q", raw, 88 + 72, reserve)
    return bytes(raw)


def fixture(frames=None, edges=None, names=None, chained=None):
    """Build complete tiny ordinary COFF with bound text/pdata/xdata relocs."""
    frames, names = frames or {}, NAMES if names is None else names
    edges = EDGES if edges is None else edges
    labels = list(names)
    symbol_ids = {label: i * 2 for i, label in enumerate(labels)}
    string_data, symbols, sections, offsets = bytearray(b"\0\0\0\0"), bytearray(), [], {}
    def encoded(name):
        data = name.encode("ascii")
        if len(data) <= 8:
            return data.ljust(8, b"\0")
        start = len(string_data)
        string_data.extend(data + b"\0")
        return b"\0" * 4 + struct.pack("<I", start)
    def unwind(frame):
        if frame <= 128:
            assert frame >= 8 and frame % 8 == 0
            return bytes([1, 5, 2, 0, 5, ((frame // 8 - 1) << 4) | 2, 1, 0x30])
        if frame < 512 * 1024:
            return bytes([1, 9, 3, 0, 9, 1]) + struct.pack("<H", frame // 8) + bytes([1, 0x30, 0, 0])
        return bytes([1, 9, 4, 0, 9, 0x11]) + struct.pack("<I", frame) + bytes([1, 0x30])
    for i, label in enumerate(labels):
        code, references = bytearray(b"\x90" * 32), []
        for j, target in enumerate(edges.get(label, ())):
            code[j * 6] = 0xE8
            references.append((j * 6 + 1, symbol_ids[target], 4))
        symbols += struct.pack("<8sIhHBB", encoded(names[label]), 0, i * 3 + 1, 0x20, 2, 0)
        symbols += struct.pack("<8sIhHBB", encoded("$unwind$" + label), 0, i * 3 + 2, 0, 3, 0)
        payload = unwind(frames.get(label, 32))
        if label == chained:
            child_offset = len(payload)
            payload += bytes([0x21, 1, 1, 0, 1, 0x70, 0, 0]) + struct.pack("<III", 0, 32, 0)
            chain_relocs = [(child_offset + 8, symbol_ids[label], 3), (child_offset + 12, symbol_ids[label], 3),
                            (child_offset + 16, symbol_ids[label] + 1, 3)]
        else:
            child_offset, chain_relocs = 0, []
        sections.append((".text$mn", bytes(code), references, 0x60500020))
        sections.append((".xdata", payload, chain_relocs, 0x40300040))
        sections.append((".pdata", struct.pack("<III", 0, 32, child_offset),
                         [(0, symbol_ids[label], 3), (4, symbol_ids[label], 3), (8, symbol_ids[label] + 1, 3)], 0x40300040))
    raw = bytearray(20 + len(sections) * 40)
    for index, (name, payload, relocs, flags) in enumerate(sections):
        pointer = len(raw)
        raw.extend(payload)
        reloc_pointer = len(raw) if relocs else 0
        for row in relocs:
            raw.extend(struct.pack("<IIH", *row))
        struct.pack_into("<8sIIIIIIHHI", raw, 20 + index * 40, name.encode().ljust(8, b"\0"), 0, 0,
                         len(payload), pointer, reloc_pointer, 0, len(relocs), 0, flags)
        offsets[(labels[index // 3], name)] = (pointer, reloc_pointer, len(payload))
    symbol_pointer = len(raw)
    raw.extend(symbols)
    struct.pack_into("<I", string_data, 0, len(string_data))
    raw.extend(string_data)
    struct.pack_into("<HHIIIHH", raw, 0, 0x8664, len(sections), 0, symbol_pointer, len(labels) * 2, 0, 0)
    return bytes(raw), offsets


class CompiledStackTests(unittest.TestCase):
    def test_complete_graph_binds_actual_frames_and_reserve(self):
        raw, _ = fixture()
        receipt = review.audit(raw, pe())
        self.assertEqual(receipt["pe_stack_reserve_bytes"], 1048576)
        self.assertEqual(receipt["unmodeled_headroom_bytes"], 131072)
        self.assertEqual(receipt["required_function_frames"]["main"]["frame_bytes"], 40)
        self.assertEqual(receipt["longest_compiled_chain_bytes"], 7 * 48)
        self.assertFalse(receipt["runtime_stack_bound_proved"])
        self.assertFalse(receipt["images_executed"])

    def test_old_overflow_chain_is_rejected_without_execution(self):
        raw, _ = fixture({"main": 304864, "pipeline": 260064, "preflight": 5280, "endpoint": 266416,
                          "native_run": 174480, "verify_image": 65680, "own_image": 65936})
        with self.assertRaisesRegex(ValueError, "COMPILED_CHAIN_BUDGET_EXCEEDED"):
            review.audit(raw, pe())

    def test_repaired_frame_sizes_fit_conservative_margin(self):
        raw, _ = fixture({"main": 130352, "pipeline": 260064, "preflight": 5280, "endpoint": 92400,
                          "phase": 87104, "recovery": 87184, "events": 125248, "native_run": 174480,
                          "verify_image": 65680, "own_image": 65936, "local_appdata": 131232})
        receipt = review.audit(raw, pe())
        self.assertLess(receipt["maximum_reviewed_compiled_bytes"] + 131072, 1048576)
        self.assertGreater(receipt["reviewed_conservative_path_bytes"]["preflight_endpoint"], 790000)

    def test_alloc_large_both_encodings_are_decoded(self):
        for size in (136, 300000, 600000):
            raw, _ = fixture({"main": size})
            self.assertEqual(review.CompiledFrames(raw).required()["main"]["frame_bytes"], size + 8)

    def test_large_single_frame_is_rejected(self):
        raw, _ = fixture({"events": 950000})
        with self.assertRaisesRegex(ValueError, "COMPILED_CHAIN_BUDGET_EXCEEDED"):
            review.audit(raw, pe())

    def test_increasing_pe_stack_cannot_bypass_gate(self):
        raw, _ = fixture()
        for reserve in (65536, 0, 2 * 1048576):
            with self.assertRaisesRegex(ValueError, "EXPECTED_ONE_MIB_STACK_RESERVE"):
                review.audit(raw, pe(reserve))

    def test_required_function_renaming_cannot_skip_its_frame(self):
        raw, _ = fixture(names={**NAMES, "recovery": "some_other_function"})
        with self.assertRaisesRegex(ValueError, "REQUIRED_FUNCTION_MISSING_OR_AMBIGUOUS:recovery"):
            review.audit(raw, pe())

    def test_old_strict_pipeline_cannot_substitute_for_observation_pipeline(self):
        raw, _ = fixture(names={**NAMES, "pipeline": "??$RunThreePhases@VV4Backend@Fake@@"})
        with self.assertRaisesRegex(ValueError, "REQUIRED_FUNCTION_MISSING_OR_AMBIGUOUS:pipeline"):
            review.audit(raw, pe())

    def test_two_observation_pipelines_cannot_hide_the_selected_frame(self):
        names = {**NAMES, "other_pipeline": "??$RunThreePhaseObservations@VV4Backend@Other@@"}
        raw, _ = fixture(names=names)
        with self.assertRaisesRegex(ValueError, "REQUIRED_FUNCTION_MISSING_OR_AMBIGUOUS:pipeline"):
            review.audit(raw, pe())

    def test_missing_required_unwind_fails_closed(self):
        raw, _ = fixture()
        changed = bytearray(raw)
        index = list(NAMES).index("events") * 3 + 2
        changed[20 + index * 40:28 + index * 40] = b".ignored"
        with self.assertRaisesRegex(ValueError, "REQUIRED_UNWIND_MISSING:events"):
            review.audit(bytes(changed), pe())

    def test_unknown_and_truncated_unwind_operation_fail(self):
        raw, offsets = fixture()
        start = offsets[("endpoint", ".xdata")][0]
        for code, count in ((0xF, 2), (0x11, 1)):
            changed = bytearray(raw)
            changed[start + 2], changed[start + 5] = count, code
            with self.assertRaisesRegex(ValueError, "UNWIND_UNKNOWN_OR_TRUNCATED_OPERATION"):
                review.audit(bytes(changed), pe())

    def test_unknown_unwind_version_fails(self):
        raw, offsets = fixture()
        changed = bytearray(raw)
        changed[offsets[("events", ".xdata")][0]] = 2
        with self.assertRaisesRegex(ValueError, "UNWIND_VERSION_OR_FLAGS"):
            review.audit(bytes(changed), pe())

    def test_pdata_requires_exact_addr32nb_relocations(self):
        raw, offsets = fixture()
        changed = bytearray(raw)
        struct.pack_into("<H", changed, offsets[("phase", ".pdata")][1] + 8, 4)
        with self.assertRaisesRegex(ValueError, "ADDR32NB_SECTION_REFERENCE_REQUIRED"):
            review.audit(bytes(changed), pe())

    def test_pdata_unwind_cannot_point_at_code(self):
        raw, offsets = fixture()
        changed = bytearray(raw)
        struct.pack_into("<I", changed, offsets[("phase", ".pdata")][1] + 24, list(NAMES).index("phase") * 2)
        with self.assertRaisesRegex(ValueError, "UNWIND_HEADER_BOUNDS"):
            review.audit(bytes(changed), pe())

    def test_recursive_compiled_code_graph_is_not_silently_bounded(self):
        raw, _ = fixture(edges={**EDGES, "own_image": ("pipeline",)})
        with self.assertRaisesRegex(ValueError, "RECURSIVE_COMPILED_GRAPH"):
            review.audit(raw, pe())

    def test_missing_native_call_binding_fails_closed(self):
        edges = {label: tuple(v for v in targets if v != "native_run") for label, targets in EDGES.items()}
        raw, _ = fixture(edges=edges)
        with self.assertRaisesRegex(ValueError, "REQUIRED_FUNCTION_NOT_REACHABLE"):
            review.audit(raw, pe())

    def test_chained_unwind_includes_primary_stack_and_register_push(self):
        raw, _ = fixture(chained="endpoint")
        self.assertEqual(review.CompiledFrames(raw).required()["endpoint"]["frame_bytes"], 48)
        self.assertEqual(review.audit(raw, pe())["longest_compiled_chain_bytes"], 7 * 48 + 8)

    def test_cyclic_unwind_chain_rejected(self):
        raw, offsets = fixture(chained="endpoint")
        changed = bytearray(raw)
        struct.pack_into("<I", changed, offsets[("endpoint", ".xdata")][0] + 8 + 16, 8)
        with self.assertRaisesRegex(ValueError, "UNWIND_CHAIN_CYCLE_OR_DEPTH"):
            review.audit(bytes(changed), pe())

    def test_bad_symbol_or_relocation_bounds_are_rejected(self):
        raw, offsets = fixture()
        changed = bytearray(raw)
        struct.pack_into("<I", changed, offsets[("main", ".text$mn")][1] + 4, 99999)
        with self.assertRaisesRegex(ValueError, "RELOCATION_REFERENCE"):
            review.audit(bytes(changed), pe())

    def test_invalid_object_and_pe_headers_are_rejected(self):
        raw, _ = fixture()
        for invalid in (b"", b"MZ" + b"\0" * 64, raw[:50]):
            with self.assertRaises(ValueError):
                review.audit(invalid, pe())
        for invalid in (b"", b"MZ" + b"\0" * 64, pe()[:-1]):
            with self.assertRaises(ValueError):
                review.audit(raw, invalid)


if __name__ == "__main__":
    unittest.main()

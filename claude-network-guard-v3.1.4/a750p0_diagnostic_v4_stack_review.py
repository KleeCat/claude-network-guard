"""Audit V4's compiled fixed stack frames without loading its object or image.

AMD64 ordinary COFF .pdata relocations bind code ranges to actual .xdata
UNWIND_INFO. Code relocations form a conservative graph: every reference to a
defined function is treated as a possible nested call, including tail calls and
callback addresses. This is a regression gate for compiled fixed frames, not a
proof of runtime, exception-handler, allocator, CRT or OS stack bounds.

Format references:
https://learn.microsoft.com/cpp/build/exception-handling-x64
https://learn.microsoft.com/windows/win32/debug/pe-format
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import struct

EXPECTED_STACK_RESERVE = 1024 * 1024
UNMODELED_HEADROOM = 128 * 1024
REQUIRED_FUNCTIONS = {
    "main": r"^wmain$",
    "pipeline": r"^\?\?\$RunThreePhaseObservations@VV4Backend@",
    "preflight": r"^\?Preflight@V4Backend@",
    "endpoint": r"^\?ObserveEndpointSnapshot@V4Backend@",
    "phase": r"^\?RunPhase@V4Backend@",
    "recovery": r"^\?ObserveRecovery@V4Backend@",
    "events": r"^\?ObserveEvents@V4Backend@",
    "native_run": r"^\?\?\$Run@UV4Payload@",
    "verify_image": r"^\?VerifyImage@native@p0@cng@@",
    "own_image": r"^\?OwnExe@native@p0@cng@@",
    "local_appdata": r"^\?LocalAppDataBase@",
}
_HEADER = struct.Struct("<HHIIIHH")
_SECTION = struct.Struct("<8sIIIIIIHHI")
_SYMBOL = struct.Struct("<8sIhHBB")
_RELOC = struct.Struct("<IIH")


def fail(reason: str) -> None:
    raise ValueError("DIAGNOSTIC_V4_STACK_" + reason)


def stack_reserve(raw: bytes) -> int:
    if not isinstance(raw, bytes) or len(raw) < 64 or raw[:2] != b"MZ":
        fail("PE_HEADER")
    offset = struct.unpack_from("<I", raw, 60)[0]
    if offset < 64 or offset + 24 + 112 > len(raw) or raw[offset:offset + 4] != b"PE\0\0":
        fail("PE_HEADER")
    machine, _, _, _, _, optional_size, _ = _HEADER.unpack_from(raw, offset + 4)
    if machine != 0x8664 or optional_size < 112 or offset + 24 + optional_size > len(raw):
        fail("PE_AMD64_OPTIONAL_HEADER")
    if struct.unpack_from("<H", raw, offset + 24)[0] != 0x20B:
        fail("PE32_PLUS_REQUIRED")
    reserve = struct.unpack_from("<Q", raw, offset + 24 + 72)[0]
    if reserve != EXPECTED_STACK_RESERVE:
        fail("EXPECTED_ONE_MIB_STACK_RESERVE")
    return reserve


class CompiledFrames:
    """Restricted ordinary-COFF decoder for stack and code-reference evidence."""

    def __init__(self, raw: bytes):
        if not isinstance(raw, bytes) or not 20 <= len(raw) <= 128 * 1024 * 1024:
            fail("OBJECT_BYTES")
        machine, count, _, pointer, symbol_count, optional, flags = _HEADER.unpack_from(raw)
        end = pointer + symbol_count * 18
        table_end = 20 + count * 40
        if (machine != 0x8664 or optional or flags & 0x200A or not 0 < count < 0x8000
                or table_end > pointer or not symbol_count or end + 4 > len(raw)):
            fail("ORDINARY_AMD64_COFF_REQUIRED")
        string_size = struct.unpack_from("<I", raw, end)[0]
        if string_size < 4 or end + string_size != len(raw):
            fail("STRING_TABLE")
        self.raw, self.strings = raw, raw[end:]
        self.sections, self.symbols = [], {}

        def name(value):
            if value[:4] == b"\0" * 4:
                return self.long_name(struct.unpack_from("<I", value, 4)[0])
            return self.short_name(value)

        index = 0
        while index < symbol_count:
            encoded, value, section, kind, storage, auxiliaries = _SYMBOL.unpack_from(raw, pointer + index * 18)
            if section < -2 or section > count or index + auxiliaries >= symbol_count:
                fail("SYMBOL_BOUNDS")
            self.symbols[index] = (name(encoded), value, section, kind, storage)
            index += auxiliaries + 1
        for i in range(count):
            (encoded, virtual_size, virtual_address, size, data, reloc, line,
             reloc_count, line_count, characteristics) = _SECTION.unpack_from(raw, 20 + i * 40)
            section_name = self.short_name(encoded)
            if section_name.startswith("/"):
                if not section_name[1:].isdigit():
                    fail("SECTION_NAME")
                section_name = self.long_name(int(section_name[1:]))
            if virtual_size or virtual_address or characteristics & 0x01000000:
                fail("UNSUPPORTED_OBJECT_SECTION")
            if size and data and not table_end <= data <= data + size <= pointer:
                fail("SECTION_BOUNDS")
            if size and not data and not characteristics & 0x80:
                fail("SECTION_DATA_MISSING")
            if reloc_count and not table_end <= reloc <= reloc + reloc_count * 10 <= pointer:
                fail("RELOCATION_BOUNDS")
            if bool(reloc) != bool(reloc_count) or (line_count and not line):
                fail("SECTION_TABLE_SHAPE")
            relocs = {}
            for j in range(reloc_count):
                address, target, relocation_kind = _RELOC.unpack_from(raw, reloc + j * 10)
                if address >= size or target not in self.symbols or address in relocs:
                    fail("RELOCATION_REFERENCE")
                relocs[address] = (target, relocation_kind)
            self.sections.append({"name": section_name, "data": raw[data:data + size] if data else b"",
                                  "size": size, "flags": characteristics, "relocs": relocs})
        self.functions = {}
        self.aliases = {}
        for name_, value, section, kind, _ in self.symbols.values():
            if section > 0 and kind & 0x30 == 0x20:
                target = self.sections[section - 1]
                if value >= target["size"] or not target["flags"] & 0x20000000:
                    fail("FUNCTION_SECTION")
                key = (section, value)
                self.aliases.setdefault(key, []).append(name_)
                if name_ in self.functions and self.functions[name_] != key:
                    fail("DUPLICATE_FUNCTION_NAME")
                self.functions[name_] = key
        self.frames = {}
        self.unwind_cache = {}
        for section in self.sections:
            if section["name"] != ".pdata":
                continue
            if section["size"] % 12 or len(section["relocs"]) != section["size"] // 4:
                fail("PDATA_SHAPE")
            for offset in range(0, section["size"], 12):
                start = self.resolve(section, offset)
                finish = self.resolve(section, offset + 4, allow_end=True)
                unwind = self.resolve(section, offset + 8)
                if start[0] != finish[0] or not start[1] < finish[1] <= self.sections[start[0] - 1]["size"]:
                    fail("PDATA_CODE_RANGE")
                if not self.sections[start[0] - 1]["flags"] & 0x20000000:
                    fail("PDATA_EXECUTABLE_RANGE")
                frame = self.decode_unwind(unwind, set())
                candidates = [key for key in self.aliases if key[0] == start[0] and key[1] <= start[1]]
                if not candidates:
                    fail("PDATA_FUNCTION_BINDING")
                function = max(candidates, key=lambda key: key[1])
                # Shrink-wrapped secondary ranges may have chained unwind records.
                # Charge the largest decoded range to the containing function.
                self.frames[function] = max(self.frames.get(function, 0), frame)
                for key in self.aliases:
                    if key[0] == start[0] and start[1] < key[1] < finish[1]:
                        self.frames[key] = max(self.frames.get(key, 0), frame)
        self.graph = {key: set() for key in self.aliases}
        # Bound the source and destination by actual executable section offsets.
        by_section = {}
        for key in self.aliases:
            by_section.setdefault(key[0], []).append(key[1])
        for offsets in by_section.values():
            offsets.sort()
        for section_id, offsets in by_section.items():
            section = self.sections[section_id - 1]
            for address, (symbol_id, kind) in section["relocs"].items():
                if kind not in range(1, 10):
                    continue
                _, value, target_section, _, _ = self.symbols[symbol_id]
                destination = (target_section, value)
                if destination not in self.aliases:
                    continue  # data/import/undefined symbols are outside this graph
                starts = [position for position in offsets if position <= address]
                if not starts:
                    fail("CODE_REFERENCE_SOURCE")
                source = (section_id, starts[-1])
                self.graph[source].add(destination)

    @staticmethod
    def short_name(raw):
        value, separator, padding = raw.partition(b"\0")
        if not value or (separator and padding.strip(b"\0")) or any(x < 33 or x > 126 for x in value):
            fail("NAME")
        return value.decode("ascii")

    def long_name(self, offset):
        if not 4 <= offset < len(self.strings):
            fail("LONG_NAME_BOUNDS")
        end = self.strings.find(b"\0", offset)
        if end < 0:
            fail("LONG_NAME_UNTERMINATED")
        return self.short_name(self.strings[offset:end])

    def resolve(self, section, offset, allow_end=False):
        if offset + 4 > len(section["data"]) or offset not in section["relocs"]:
            fail("RVA_RELOCATION_REQUIRED")
        target, kind = section["relocs"][offset]
        _, value, section_id, _, _ = self.symbols[target]
        if kind != 3 or not 1 <= section_id <= len(self.sections):
            fail("ADDR32NB_SECTION_REFERENCE_REQUIRED")
        value += struct.unpack_from("<I", section["data"], offset)[0]
        if value > self.sections[section_id - 1]["size"] or (not allow_end and value == self.sections[section_id - 1]["size"]):
            fail("RVA_TARGET_BOUNDS")
        return section_id, value

    def decode_unwind(self, key, ancestors):
        if key in self.unwind_cache:
            return self.unwind_cache[key]
        if key in ancestors or len(ancestors) >= 32:
            fail("UNWIND_CHAIN_CYCLE_OR_DEPTH")
        ancestors = ancestors | {key}
        section_id, base = key
        section = self.sections[section_id - 1]
        data = section["data"]
        if section["name"] != ".xdata" or base % 4 or base + 4 > len(data):
            fail("UNWIND_HEADER_BOUNDS")
        version, prologue, count, frame_register = data[base:base + 4]
        flags = version >> 3
        if version & 7 != 1 or flags > 4 or (flags & 4 and flags & 3):
            fail("UNWIND_VERSION_OR_FLAGS")
        if (frame_register & 15) not in (0, 3, 5, 6, 7, 12, 13, 14, 15) or (not frame_register & 15 and frame_register):
            fail("UNWIND_FRAME_REGISTER")
        if base + 4 + count * 2 > len(data):
            fail("UNWIND_CODES_TRUNCATED")
        slots = [struct.unpack_from("<H", data, base + 4 + i * 2)[0] for i in range(count)]
        index, stack, previous = 0, 0, prologue
        while index < count:
            code = slots[index]
            offset, operation, info = code & 255, (code >> 8) & 15, code >> 12
            if offset > previous:
                fail("UNWIND_CODE_ORDER")
            previous = offset
            consumed = {0: 1, 1: 2 if info == 0 else 3, 2: 1, 3: 1,
                        4: 2, 5: 3, 8: 2, 9: 3, 10: 1}.get(operation)
            if consumed is None or index + consumed > count:
                fail("UNWIND_UNKNOWN_OR_TRUNCATED_OPERATION")
            if operation in (0, 4, 5) and info not in (3, 5, 6, 7, 12, 13, 14, 15):
                fail("UNWIND_NONVOL_REGISTER")
            if operation in (8, 9) and info < 6:
                fail("UNWIND_XMM_REGISTER")
            if operation == 0:
                stack += 8
            elif operation == 1:
                if info not in (0, 1):
                    fail("UNWIND_ALLOC_LARGE_INFO")
                allocation = slots[index + 1] * 8 if info == 0 else slots[index + 1] | slots[index + 2] << 16
                if not allocation or allocation % 8:
                    fail("UNWIND_ALLOCATION_ALIGNMENT")
                stack += allocation
            elif operation == 2:
                stack += info * 8 + 8
            elif operation == 3:
                if info or not frame_register & 15:
                    fail("UNWIND_FRAME_REGISTER")
            elif operation == 10:
                if info not in (0, 1):
                    fail("UNWIND_MACHINE_FRAME_INFO")
                stack += 40 + info * 8
            index += consumed
        trailer = base + 4 + ((count + 1) & ~1) * 2
        if flags & 4:
            if trailer + 12 > len(data):
                fail("UNWIND_CHAIN_TRUNCATED")
            stack += self.decode_unwind(self.resolve(section, trailer + 8), ancestors)
        elif flags & 3 and trailer + 4 > len(data):
            fail("UNWIND_HANDLER_TRUNCATED")
        if stack > EXPECTED_STACK_RESERVE * 16:
            fail("UNWIND_FRAME_UNREASONABLE")
        self.unwind_cache[key] = stack
        return stack

    def required(self):
        result = {}
        for label, pattern in REQUIRED_FUNCTIONS.items():
            candidates = [(name, key) for name, key in self.functions.items() if re.match(pattern, name)]
            if len(candidates) != 1:
                fail("REQUIRED_FUNCTION_MISSING_OR_AMBIGUOUS:" + label)
            name, key = candidates[0]
            if key not in self.frames:
                fail("REQUIRED_UNWIND_MISSING:" + label)
            result[label] = {"name": name, "location": key, "frame_bytes": self.frames[key]}
        return result

    def longest_chain(self, root):
        memo, active = {}, set()
        def visit(key):
            if key in active:
                fail("RECURSIVE_COMPILED_GRAPH")
            if key in memo:
                return memo[key]
            active.add(key)
            best = (0, [])
            for target in sorted(self.graph[key]):
                candidate = visit(target)
                if candidate[0] > best[0]:
                    best = candidate
            active.remove(key)
            # A return-address slot is charged even to leaf/tail/callback edges.
            out = self.frames.get(key, 0) + 8 + best[0], [key] + best[1]
            memo[key] = out
            return out
        size, keys = visit(root)
        return size, [{"name": min(self.aliases[key]), "frame_bytes": self.frames.get(key, 0),
                       "return_address_bytes": 8} for key in keys]


def verify_v4_stack_budget(object_raw: bytes, pe_raw: bytes) -> dict:
    """Bind required V4 functions and enforce a 128 KiB headroom regression gate."""
    reserve = stack_reserve(pe_raw)
    compiled = CompiledFrames(object_raw)
    required = compiled.required()
    size, chain = compiled.longest_chain(required["main"]["location"])
    # No required role may disappear from the graph (e.g. broken relocation binding).
    reachable = set()
    pending = [required["main"]["location"]]
    while pending:
        key = pending.pop()
        if key in reachable:
            continue
        reachable.add(key)
        pending.extend(compiled.graph[key])
    # MSVC may inline Preflight into the pipeline while retaining its unused
    # out-of-line COMDAT. Existence and its frame still enter the conservative
    # reviewed paths below, but unreachable COMDATs are not graph-call evidence.
    if any(required[label]["location"] not in reachable for label in ("pipeline", "native_run", "verify_image", "own_image")):
        fail("REQUIRED_FUNCTION_NOT_REACHABLE")
    paths = {
        "preflight_endpoint": ("main", "pipeline", "preflight", "endpoint", "native_run", "verify_image", "own_image"),
        "recovery": ("main", "pipeline", "recovery", "native_run", "verify_image", "own_image"),
        "phase": ("main", "pipeline", "phase", "native_run", "verify_image", "own_image"),
        "events": ("main", "events", "native_run", "verify_image", "own_image"),
        "local_appdata": ("main", "pipeline", "preflight", "local_appdata"),
    }
    path_bytes = {label: sum(required[key]["frame_bytes"] + 8 for key in keys)
                  for label, keys in paths.items()}
    maximum = max(size, *path_bytes.values())
    if maximum + UNMODELED_HEADROOM > reserve:
        fail("COMPILED_CHAIN_BUDGET_EXCEEDED:" + str(maximum) + "+" + str(UNMODELED_HEADROOM) + ">" + str(reserve))
    return {"schema": "CNG_A750P0_DIAGNOSTIC_V4_COMPILED_STACK_REVIEW_V1",
            "object_sha256": hashlib.sha256(object_raw).hexdigest().upper(),
            "pe_sha256": hashlib.sha256(pe_raw).hexdigest().upper(),
            "pe_stack_reserve_bytes": reserve, "unmodeled_headroom_bytes": UNMODELED_HEADROOM,
            "longest_compiled_chain_bytes": size, "longest_compiled_chain": chain,
            "reviewed_conservative_path_bytes": path_bytes,
            "maximum_reviewed_compiled_bytes": maximum,
            "required_function_frames": {label: {"name": row["name"], "frame_bytes": row["frame_bytes"]}
                                         for label, row in required.items()},
            "scope": "COMPILED_FIXED_FRAMES_AND_CONSERVATIVE_LOCAL_CODE_REFERENCE_GRAPH",
            "runtime_stack_bound_proved": False, "images_executed": False}


audit = verify_v4_stack_budget


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("object", type=Path)
    parser.add_argument("pe", type=Path)
    args = parser.parse_args()
    print(json.dumps(verify_v4_stack_budget(args.object.read_bytes(), args.pe.read_bytes()), sort_keys=True))


if __name__ == "__main__":
    main()

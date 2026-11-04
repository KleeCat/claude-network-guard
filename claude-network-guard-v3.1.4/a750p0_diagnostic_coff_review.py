"""Inspect native AMD64 payload COFF objects without loading or executing them.

This checks application-object symbol references, not the provenance of imports
subsequently added by a linker or its libraries. PE, bigobj and LTCG containers
are outside this deliberately restricted ordinary-COFF contract.
Format reference: https://learn.microsoft.com/windows/win32/debug/pe-format
"""
from __future__ import annotations

import hashlib
import re
import struct


FORBIDDEN = re.compile(
    r"^(?:Fwpm|Fwps|Audit|Reg|WinHttp|Internet|URLDownload|ShellExecute|WinExec|"
    r"CreateProcess|CreateService|OpenSCManager|OpenService|StartService|ControlService|DeleteService|"
    r"ChangeServiceConfig|TerminateProcess|OpenProcess|DuplicateHandle|"
    r"CreateRemoteThread|NtCreateThreadEx|RtlCreateUserThread)", re.IGNORECASE)
_HEADER = struct.Struct("<HHIIIHH")
_SECTION = struct.Struct("<8sIIIIIIHHI")
_SYMBOL = struct.Struct("<8sIhHBB")
_RELOCATION = struct.Struct("<IIH")
_STORAGE_CLASSES = frozenset(range(19)) | {100, 101, 102, 103, 104, 105, 107, 255}


def _fail(reason: str) -> None:
    raise ValueError("DIAGNOSTIC_COFF_" + reason)


def _normalize(name: str) -> str:
    # Both AMD64 import thunks and traditional x86 decorations are recognized;
    # accepting an x86 spelling never means accepting an x86 object container.
    name = re.sub(r"^_+imp_", "", name.lstrip("@"), flags=re.IGNORECASE)
    name = name.lstrip("_@")
    return re.sub(r"@\d+$", "", name)


def _check_name(name: str) -> None:
    if FORBIDDEN.match(_normalize(name)):
        _fail("FORBIDDEN_SYMBOL:" + name)


def verify_payload_object(raw: bytes) -> dict:
    """Return a deterministic JSON-ready receipt, or raise ``ValueError``.

    All primary symbol names are screened, including locally defined symbols.
    Auxiliary records are bounded, checked by their parent symbol's format and
    screened for records masquerading as forbidden short/long-name symbols.
    The receipt proves only what this exact object's symbol tables reference.
    """
    if not isinstance(raw, bytes):
        _fail("BYTES_REQUIRED")
    if raw.startswith((b"MZ", b"PE\0\0")):
        _fail("PE_NOT_OBJECT")
    if raw.startswith(b"\0\0\xff\xff"):
        _fail("BIGOBJ_OR_LTCG_UNSUPPORTED")
    if len(raw) < _HEADER.size:
        _fail("HEADER_TRUNCATED")
    machine, section_count, _, symbol_pointer, symbol_count, optional_size, flags = _HEADER.unpack_from(raw)
    if machine != 0x8664:
        _fail("AMD64_REQUIRED")
    if optional_size or flags & (0x0002 | 0x0008 | 0x2000):
        _fail("ORDINARY_UNSTRIPPED_OBJECT_REQUIRED")
    if not 0 < section_count < 0x8000:
        _fail("SECTION_COUNT")
    header_end = _HEADER.size + section_count * _SECTION.size
    if header_end > len(raw):
        _fail("SECTION_TABLE_TRUNCATED")
    if not symbol_count or not symbol_pointer:
        _fail("SYMBOL_TABLE_REQUIRED")
    symbol_end = symbol_pointer + symbol_count * _SYMBOL.size
    if symbol_pointer < header_end or symbol_end + 4 > len(raw):
        _fail("SYMBOL_TABLE_TRUNCATED")
    string_size = struct.unpack_from("<I", raw, symbol_end)[0]
    if string_size < 4 or symbol_end + string_size != len(raw):
        _fail("STRING_TABLE_BOUNDS")
    string_table = raw[symbol_end:]
    if string_size > 4 and string_table[-1] != 0:
        _fail("STRING_TABLE_UNTERMINATED")

    def text(data: bytes) -> str:
        if not data or any(byte < 33 or byte > 126 for byte in data):
            _fail("INVALID_NAME")
        return data.decode("ascii")

    def long_name(offset: int) -> str:
        if not 4 <= offset < string_size:
            _fail("LONG_NAME_BOUNDS")
        end = string_table.find(b"\0", offset)
        if end < 0:
            _fail("LONG_NAME_UNTERMINATED")
        return text(string_table[offset:end])

    def short_name(data: bytes) -> str:
        value, separator, padding = data.partition(b"\0")
        if separator and padding.strip(b"\0"):
            _fail("SHORT_NAME_PADDING")
        return text(value)

    def symbol_name(data: bytes) -> str:
        if data[:4] == b"\0" * 4:
            return long_name(struct.unpack_from("<I", data, 4)[0])
        return short_name(data)

    ranges = [(0, header_end, "HEADERS"), (symbol_pointer, len(raw), "SYMBOLS_AND_STRINGS")]

    def region(pointer: int, size: int, label: str) -> None:
        if not size or pointer < header_end or pointer + size > symbol_pointer:
            _fail(label + "_BOUNDS")
        ranges.append((pointer, pointer + size, label))

    sections = []
    for index in range(section_count):
        (name_bytes, virtual_size, virtual_address, data_size, data_pointer,
         reloc_pointer, line_pointer, reloc_count, line_count, characteristics) = _SECTION.unpack_from(
             raw, _HEADER.size + index * _SECTION.size)
        if name_bytes.startswith(b"/"):
            offset = short_name(name_bytes)[1:]
            if not re.fullmatch(r"[0-9]+", offset):
                _fail("SECTION_LONG_NAME")
            name = long_name(int(offset))
        else:
            name = short_name(name_bytes)
        if virtual_size or virtual_address:
            _fail("OBJECT_SECTION_VIRTUAL_ADDRESS")
        if data_pointer and data_size:
            region(data_pointer, data_size, "SECTION_DATA")
        elif data_pointer and not header_end <= data_pointer <= symbol_pointer:
            _fail("SECTION_DATA_BOUNDS")
        elif data_size and not characteristics & 0x00000080:
            _fail("SECTION_DATA_MISSING")
        relocation_total = reloc_count
        relocation_skip = 0
        if characteristics & 0x01000000:
            if reloc_count != 0xffff or reloc_pointer < header_end or reloc_pointer + 10 > symbol_pointer:
                _fail("RELOCATION_OVERFLOW_HEADER")
            relocation_total, sentinel_index, sentinel_type = _RELOCATION.unpack_from(raw, reloc_pointer)
            if relocation_total <= 0xffff or sentinel_index or sentinel_type:
                _fail("RELOCATION_OVERFLOW_HEADER")
            relocation_skip = 1
        if relocation_total:
            region(reloc_pointer, relocation_total * 10, "RELOCATION_TABLE")
        elif reloc_pointer:
            _fail("RELOCATION_POINTER_WITHOUT_RECORDS")
        if line_count:
            region(line_pointer, line_count * 6, "LINE_TABLE")
        elif line_pointer:
            _fail("LINE_POINTER_WITHOUT_RECORDS")
        sections.append({"name": name, "size": data_size, "relocCount": reloc_count,
                         "relocPointer": reloc_pointer, "relocTotal": relocation_total,
                         "relocSkip": relocation_skip, "linePointer": line_pointer, "lineCount": line_count})
    ranges.sort()
    for previous, current in zip(ranges, ranges[1:]):
        if current[0] < previous[1]:
            _fail("OVERLAPPING_TABLES")

    primary = {}
    references = []
    undefined = []
    auxiliary_count = 0
    index = 0
    while index < symbol_count:
        offset = symbol_pointer + index * _SYMBOL.size
        name_bytes, value, section, symbol_type, storage, auxiliary = _SYMBOL.unpack_from(raw, offset)
        name = symbol_name(name_bytes)
        _check_name(name)
        if section < -2 or section > section_count or storage not in _STORAGE_CLASSES:
            _fail("SYMBOL_FIELDS")
        if index + auxiliary >= symbol_count:
            _fail("AUXILIARY_COUNT")
        primary[index] = (name, section, symbol_type, storage)
        if storage in {2, 105} and section == 0:
            undefined.append(name)
        aux_bytes = raw[offset + 18:offset + (auxiliary + 1) * 18]
        def auxiliary_failure(reason: str) -> None:
            detail = (name[:160] + ":section=" + str(section) + ":value=" + str(value) +
                      ":type=" + str(symbol_type) + ":storage=" + str(storage) +
                      ":aux=" + str(auxiliary) + ":raw=" + aux_bytes[:36].hex())
            _fail(reason + ":" + detail)
        # Reject a forbidden primary record hidden by a forged auxiliary count.
        for aux_offset in range(0, len(aux_bytes), 18):
            try:
                candidate = symbol_name(aux_bytes[aux_offset:aux_offset + 8])
            except ValueError:
                continue
            _check_name(candidate)
        for run in re.findall(rb"[\x21-\x7e]+", aux_bytes):
            _check_name(run.decode("ascii"))
        if storage == 103:
            if name != ".file" or section != -2 or value or symbol_type or not auxiliary:
                _fail("FILE_AUXILIARY_SHAPE")
            filename, separator, padding = aux_bytes.partition(b"\0")
            if not filename or (separator and padding.strip(b"\0")) or any(byte < 32 for byte in filename):
                _fail("FILE_AUXILIARY_SHAPE")
        elif storage == 105:
            # A weak external function retains the ordinary function type.
            if auxiliary != 1 or section or value or symbol_type not in {0, 0x20}:
                auxiliary_failure("WEAK_AUXILIARY_SHAPE")
            target, search = struct.unpack_from("<II", aux_bytes)
            if search not in {1, 2, 3, 4} or aux_bytes[8:] != b"\0" * 10:
                auxiliary_failure("WEAK_AUXILIARY_SHAPE")
            references.append(target)
        elif auxiliary:
            if auxiliary != 1:
                _fail("UNSUPPORTED_AUXILIARY_SHAPE")
            if storage == 3 and section > 0 and not value and not symbol_type:
                length, relocs, lines, _, associated, selection, reserved, high = struct.unpack("<IHHIHBBH", aux_bytes)
                target = sections[section - 1]
                if (name != target["name"] or length != target["size"] or relocs != target["relocCount"] or
                        lines != target["lineCount"] or selection > 7 or reserved or high or
                        associated > section_count or (selection == 5 and not associated)):
                    _fail("SECTION_AUXILIARY_SHAPE")
            elif storage == 2 and section > 0 and symbol_type & 0x30 == 0x20:
                tag, size, lines, following, unused = struct.unpack("<IIIIH", aux_bytes)
                if unused or value + size > sections[section - 1]["size"]:
                    _fail("FUNCTION_AUXILIARY_SHAPE")
                references.extend(ref for ref in (tag, following) if ref)
                target = sections[section - 1]
                if lines and not (target["linePointer"] <= lines < target["linePointer"] + target["lineCount"] * 6
                                  and (lines - target["linePointer"]) % 6 == 0):
                    _fail("FUNCTION_LINE_POINTER")
            elif storage == 101 and name in {".bf", ".ef"} and section > 0:
                if aux_bytes[:4] != b"\0" * 4 or aux_bytes[6:12] != b"\0" * 6 or aux_bytes[16:] != b"\0" * 2:
                    _fail("FUNCTION_MARKER_AUXILIARY_SHAPE")
                following = struct.unpack_from("<I", aux_bytes, 12)[0]
                if following:
                    references.append(following)
            else:
                _fail("UNSUPPORTED_AUXILIARY_SHAPE")
        auxiliary_count += auxiliary
        index += auxiliary + 1

    for target in references:
        if target not in primary:
            _fail("AUXILIARY_SYMBOL_REFERENCE")
    for section in sections:
        for index in range(section["relocSkip"], section["relocTotal"]):
            address, target, _ = _RELOCATION.unpack_from(raw, section["relocPointer"] + index * 10)
            if target not in primary or address >= section["size"]:
                _fail("RELOCATION_SYMBOL_REFERENCE")
        for index in range(section["lineCount"]):
            address, line = struct.unpack_from("<IH", raw, section["linePointer"] + index * 6)
            if line == 0 and address not in primary:
                _fail("LINE_SYMBOL_REFERENCE")
    return {
        "schema": "CNG_A750P0_DIAGNOSTIC_PAYLOAD_COFF_REVIEW_V1",
        "objectSHA256": hashlib.sha256(raw).hexdigest().upper(), "bytes": len(raw),
        "machine": "AMD64", "machineCode": machine, "sectionCount": section_count,
        "symbolCount": symbol_count, "primarySymbolCount": len(primary),
        "auxiliarySymbolCount": auxiliary_count,
        "undefinedExternalSymbolCount": len(undefined),
        "undefinedExternalSymbols": sorted(undefined),
        "normalizedUndefinedExternalSymbols": sorted(_normalize(name) for name in undefined),
    }

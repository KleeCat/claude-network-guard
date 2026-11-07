"""Read-only, bounded classic-PCAP evidence decoding for the A7-05 lab.

This module never opens a socket or changes a namespace.  A successful decode
only establishes the captured bytes; policy and endpoint attribution belong to
the independent experiment reviewer.
"""

from __future__ import annotations

from collections import defaultdict
import ipaddress
from pathlib import Path
import struct

MAX_BYTES = 64 * 1024 * 1024
MAX_RECORDS = 200_000
DNS_PORTS = {53, 1053, 5353, 5354}
MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000),
    b"\xa1\xb2\xc3\xd4": (">", 1_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1),
    b"\xa1\xb2\x3c\x4d": (">", 1),
}


class PcapError(ValueError):
    """A capture is incomplete, ambiguous, malformed or outside lab limits."""


def _require(condition, message):
    if not condition:
        raise PcapError(message)


def _ipv4_offset(frame, linktype):
    """Return the IPv4 offset, or None for an explicitly different protocol."""
    if linktype == 1:
        _require(len(frame) >= 14, "short Ethernet header")
        protocol = struct.unpack_from("!H", frame, 12)[0]
        offset = 14
        depth = 0
        while protocol in (0x8100, 0x88A8, 0x9100):
            depth += 1
            _require(depth <= 2 and len(frame) >= offset + 4, "invalid VLAN header")
            protocol = struct.unpack_from("!H", frame, offset + 2)[0]
            offset += 4
        return offset if protocol == 0x0800 else None
    if linktype == 113:
        _require(len(frame) >= 16, "short Linux SLL header")
        return 16 if struct.unpack_from("!H", frame, 14)[0] == 0x0800 else None
    if linktype == 276:
        _require(len(frame) >= 20, "short Linux SLL2 header")
        return 20 if struct.unpack_from("!H", frame, 0)[0] == 0x0800 else None
    _require(linktype in (12, 101), "unsupported linktype")
    _require(bool(frame), "empty raw-IP frame")
    version = frame[0] >> 4
    _require(version in (4, 6), "invalid raw-IP version")
    return 0 if version == 4 else None


def _decode_frame(frame, linktype, timestamp_ns, index):
    offset = _ipv4_offset(frame, linktype)
    if offset is None:
        return None
    _require(len(frame) >= offset + 20, "short IPv4 header")
    ip = memoryview(frame)[offset:]
    _require(ip[0] >> 4 == 4, "EtherType/IPv4 version mismatch")
    header_bytes = (ip[0] & 15) * 4
    _require(20 <= header_bytes <= 60 and len(ip) >= header_bytes, "invalid IPv4 IHL")
    total_bytes = struct.unpack_from("!H", ip, 2)[0]
    _require(header_bytes <= total_bytes <= len(ip), "invalid or truncated IPv4 total length")
    fragment = struct.unpack_from("!H", ip, 6)[0]
    _require(not fragment & 0x8000, "reserved IPv4 fragment flag")
    _require(not fragment & 0x3FFF, "fragmented IPv4 is not complete lab evidence")
    protocol = ip[9]
    if protocol not in (6, 17):
        return None
    transport = ip[header_bytes:total_bytes]
    row = {
        "packet_index": index,
        "timestamp_ns": timestamp_ns,
        "src": str(ipaddress.IPv4Address(bytes(ip[12:16]))),
        "dst": str(ipaddress.IPv4Address(bytes(ip[16:20]))),
        "protocol": protocol,
        "ip_id": struct.unpack_from("!H", ip, 4)[0],
    }
    if linktype == 276:
        row["interface"] = struct.unpack_from("!I", frame, 4)[0]
    if protocol == 17:
        _require(len(transport) >= 8, "short UDP header")
        sport, dport, length = struct.unpack_from("!HHH", transport)
        _require(8 <= length == len(transport), "invalid or truncated UDP length")
        row.update(sport=sport, dport=dport, payload=bytes(transport[8:length]).hex())
    else:
        _require(len(transport) >= 20, "short TCP header")
        sport, dport, seq, ack = struct.unpack_from("!HHII", transport)
        tcp_bytes = (transport[12] >> 4) * 4
        _require(20 <= tcp_bytes <= len(transport), "invalid or truncated TCP data offset")
        flags = transport[13] | ((transport[12] & 1) << 8)
        row.update(sport=sport, dport=dport, tcp_seq=seq, tcp_ack=ack,
                   tcp_flags=flags, payload=bytes(transport[tcp_bytes:]).hex())
    return row


def load_pcap(path):
    """Decode complete IPv4 TCP/UDP records from bounded classic PCAP.

    Non-IPv4 and non-TCP/UDP frames are counted as skipped.  Checksums are not
    validated because Linux captures may contain checksum-offload placeholders.
    A snapshot-truncated frame, malformed supported packet or IPv4 fragment
    fails the entire decode rather than silently disappearing from evidence.
    """
    path = Path(path)
    _require(24 <= path.stat().st_size <= MAX_BYTES, "PCAP size outside bounds")
    raw = path.read_bytes()
    _require(24 <= len(raw) <= MAX_BYTES, "PCAP size changed or outside bounds")
    _require(raw[:4] in MAGIC, "unsupported PCAP magic (classic PCAP required)")
    endian, fraction_scale = MAGIC[raw[:4]]
    major, minor, _zone, _sigfigs, snaplen, linktype = struct.unpack_from(endian + "HHIIII", raw, 4)
    _require((major, minor) == (2, 4), "unsupported PCAP version")
    _require(1 <= snaplen <= MAX_BYTES, "invalid PCAP snapshot length")
    _require(linktype in (1, 12, 101, 113, 276), "unsupported PCAP linktype")
    cursor, total, skipped = 24, 0, 0
    packets = []
    while cursor < len(raw):
        _require(total < MAX_RECORDS, "too many PCAP records")
        _require(len(raw) - cursor >= 16, f"PCAP record {total}: truncated header")
        seconds, fraction, captured, original = struct.unpack_from(endian + "IIII", raw, cursor)
        cursor += 16
        _require(fraction < 1_000_000_000 // fraction_scale,
                 f"PCAP record {total}: timestamp fraction outside bounds")
        _require(0 < captured == original <= snaplen,
                 f"PCAP record {total}: snapshot truncated or invalid record length")
        _require(captured <= len(raw) - cursor, f"PCAP record {total}: truncated frame")
        frame = raw[cursor:cursor + captured]
        cursor += captured
        timestamp_ns = seconds * 1_000_000_000 + fraction * fraction_scale
        try:
            packet = _decode_frame(frame, linktype, timestamp_ns, total)
        except PcapError as exc:
            raise PcapError(f"PCAP record {total}: {exc}") from exc
        total += 1
        if packet is None:
            skipped += 1
        else:
            packets.append(packet)
    return {
        "linktype": linktype,
        "timestamp_resolution_ns": fraction_scale,
        "total_packets": total,
        "skipped_packets": skipped,
        "packets": packets,
    }


def _stream_key(packet):
    return packet["src"], packet["dst"], packet["sport"], packet["dport"]


def _sequence_distance(sequence, anchor):
    # Each bounded capture spans far less than half the 32-bit sequence space.
    return ((sequence - anchor + (1 << 31)) % (1 << 32)) - (1 << 31)


def tcp_streams(packets):
    """Reassemble directional TCP payload, rejecting reuse, gaps and conflicts.

    Repeated identical bytes and identical SYN retransmissions are accepted.
    Distinct SYN sequence numbers for one directional tuple are rejected: the
    fixed lab uses fresh ephemeral ports and does not reuse TCP tuples.  Streams
    without payload are omitted.  ``segments`` retain original segment timing,
    including retransmissions; this is not an assertion of a complete session.
    """
    _require(len(packets) <= MAX_RECORDS, "too many input packets")
    groups = defaultdict(list)
    for packet in packets:
        if packet["protocol"] == 6:
            groups[_stream_key(packet)].append(packet)
    streams = []
    for key, group in groups.items():
        syn = {packet["tcp_seq"] for packet in group if packet["tcp_flags"] & 2}
        _require(len(syn) <= 1, f"TCP tuple reused with different SYN sequence: {key}")
        data = [packet for packet in group if packet["payload"]]
        if not data:
            continue
        _require(all(len(packet["payload"]) % 2 == 0 for packet in data), "invalid TCP payload hex")
        first_seq = data[0]["tcp_seq"] + bool(data[0]["tcp_flags"] & 2)
        anchor = (next(iter(syn)) + 1 if syn else first_seq) % (1 << 32)
        segments = []
        for packet in data:
            sequence = (packet["tcp_seq"] + bool(packet["tcp_flags"] & 2)) % (1 << 32)
            position = _sequence_distance(sequence, anchor)
            try:
                value = bytes.fromhex(packet["payload"])
            except ValueError as exc:
                raise PcapError("invalid TCP payload hex") from exc
            segments.append((position, value, packet))
        segments.sort(key=lambda item: (item[0], item[2]["packet_index"]))
        origin = segments[0][0]
        _require(not syn or origin == 0, f"TCP initial payload gap or invalid sequence: {key}")
        end = max(position + len(value) for position, value, _ in segments)
        _require(0 < end - origin <= MAX_BYTES, f"TCP stream span outside bounds: {key}")
        combined = bytearray()
        metadata = []
        for position, value, packet in segments:
            offset = position - origin
            _require(offset <= len(combined), f"TCP payload sequence gap: {key}")
            overlap = min(len(combined) - offset, len(value))
            _require(combined[offset:offset + overlap] == value[:overlap],
                     f"TCP retransmission or overlap conflicts: {key}")
            combined.extend(value[overlap:])
            metadata.append({
                "packet_index": packet["packet_index"],
                "timestamp_ns": packet["timestamp_ns"],
                "seq": packet["tcp_seq"],
                "offset": offset,
                "bytes": len(value),
                "overlap_bytes": overlap,
            })
        times = [packet["timestamp_ns"] for packet in data]
        streams.append(dict(zip(("src", "dst", "sport", "dport"), key),
                            payload=combined.hex(), first_ns=min(times), last_ns=max(times),
                            syn_seen=bool(syn), segments=metadata))
    return streams


def dns_messages(packets):
    """Extract full wire DNS messages on lab DNS ports, including TCP framing."""
    result = []
    for packet in packets:
        if packet["protocol"] != 17 or not ({packet["sport"], packet["dport"]} & DNS_PORTS):
            continue
        _require(len(packet["payload"]) >= 24, "short UDP DNS message")
        result.append({
            "transport": "udp", "src": packet["src"], "dst": packet["dst"],
            "sport": packet["sport"], "dport": packet["dport"],
            "timestamp_ns": packet["timestamp_ns"],
            "first_ns": packet["timestamp_ns"], "last_ns": packet["timestamp_ns"],
            "wire": packet["payload"],
        })
    # Reassemble only DNS tuples; unrelated TCP policy failures must not make a
    # pure DNS extraction depend on non-DNS stream completeness.
    dns_tcp = [packet for packet in packets if packet["protocol"] == 6 and
               ({packet["sport"], packet["dport"]} & DNS_PORTS)]
    for stream in tcp_streams(dns_tcp):
        raw = bytes.fromhex(stream["payload"])
        cursor = 0
        while cursor < len(raw):
            start = cursor
            _require(len(raw) - cursor >= 2, "truncated DNS TCP length prefix")
            length = struct.unpack_from("!H", raw, cursor)[0]
            cursor += 2
            _require(length >= 12, "short DNS TCP message")
            _require(length <= len(raw) - cursor, "truncated DNS TCP message")
            end = cursor + length
            covering = [segment["timestamp_ns"] for segment in stream["segments"]
                        if segment["offset"] < end and segment["offset"] + segment["bytes"] > start]
            _require(bool(covering), "DNS TCP message lacks captured segment")
            result.append({
                "transport": "tcp", "src": stream["src"], "dst": stream["dst"],
                "sport": stream["sport"], "dport": stream["dport"],
                "timestamp_ns": min(covering), "first_ns": min(covering), "last_ns": max(covering),
                "wire": raw[cursor:end].hex(),
            })
            cursor = end
    return sorted(result, key=lambda message: (message["timestamp_ns"], message["src"],
                                               message["sport"], message["wire"]))

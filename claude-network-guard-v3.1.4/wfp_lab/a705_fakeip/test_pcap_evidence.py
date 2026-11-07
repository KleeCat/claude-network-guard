"""Synthetic decoder controls; these do not establish any live network result."""

from pathlib import Path
import socket
import struct
import tempfile
import unittest

from pcap_evidence import PcapError, dns_messages, load_pcap, tcp_streams


DNS = struct.pack("!HHHHHH", 0xA705, 0x0100, 0, 0, 0, 0)


def ipv4(transport, protocol, *, fragments=0):
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(transport), 7, fragments,
                       64, protocol, 0, socket.inet_aton("192.0.2.1"),
                       socket.inet_aton("192.0.2.2")) + transport


def udp(payload=DNS):
    return ipv4(struct.pack("!HHHH", 50000, 5353, 8 + len(payload), 0) + payload, 17)


def tcp(seq, payload=b"", flags=0x18, sport=50001, dport=5353):
    segment = struct.pack("!HHIIBBHHH", sport, dport, seq, 0, 0x50, flags, 8192, 0, 0)
    return ipv4(segment + payload, 6)


def link_frame(ip, linktype):
    if linktype == 1:
        return b"\0" * 12 + b"\x08\x00" + ip
    if linktype == 113:
        return b"\0" * 14 + b"\x08\x00" + ip
    if linktype == 276:
        return struct.pack("!HHIHBB8s", 0x0800, 0, 7, 1, 0, 6, b"\0" * 8) + ip
    return ip


def pcap(frames, *, linktype=1, endian="<", nano=False):
    magic = (b"\x4d\x3c\xb2\xa1" if nano else b"\xd4\xc3\xb2\xa1")
    if endian == ">":
        magic = magic[::-1]
    result = magic + struct.pack(endian + "HHIIII", 2, 4, 0, 0, 65535, linktype)
    for index, ip in enumerate(frames):
        frame = link_frame(ip, linktype)
        result += struct.pack(endian + "IIII", 100 + index, 123, len(frame), len(frame)) + frame
    return result


class DecoderControls(unittest.TestCase):
    def decode(self, raw):
        with tempfile.TemporaryDirectory(prefix="a705-pcap-unit-") as temp:
            path = Path(temp) / "capture.pcap"
            path.write_bytes(raw)
            return load_pcap(path)

    def test_all_supported_linktypes_and_timestamp_encodings(self):
        for linktype in (1, 12, 101, 113, 276):
            for endian in ("<", ">"):
                for nano in (False, True):
                    with self.subTest(linktype=linktype, endian=endian, nano=nano):
                        decoded = self.decode(pcap([udp()], linktype=linktype, endian=endian, nano=nano))
                        self.assertEqual(decoded["total_packets"], 1)
                        self.assertEqual(decoded["skipped_packets"], 0)
                        row = decoded["packets"][0]
                        self.assertEqual(row["payload"], DNS.hex())
                        self.assertEqual(row["timestamp_ns"], 100_000_000_000 + (123 if nano else 123000))
                        self.assertEqual((row["src"], row["dst"], row["sport"], row["dport"]),
                                         ("192.0.2.1", "192.0.2.2", 50000, 5353))
                        if linktype == 276:
                            self.assertEqual(row["interface"], 7)
                        self.assertEqual(dns_messages(decoded["packets"])[0]["wire"], DNS.hex())

    def test_vlan_and_padding(self):
        raw = pcap([udp()])
        frame = b"\0" * 12 + b"\x81\x00\x00\x01\x08\x00" + udp() + b"\0" * 8
        raw = raw[:24] + struct.pack("<IIII", 100, 0, len(frame), len(frame)) + frame
        self.assertEqual(self.decode(raw)["packets"][0]["payload"], DNS.hex())

    def test_skips_arp_and_ipv6_explicitly(self):
        arp = b"\0" * 12 + b"\x08\x06" + b"\0" * 28
        raw = pcap([]) + struct.pack("<IIII", 100, 0, len(arp), len(arp)) + arp
        decoded = self.decode(raw)
        self.assertEqual((decoded["total_packets"], decoded["skipped_packets"]), (1, 1))
        self.assertEqual(decoded["packets"], [])
        ipv6 = b"\x60" + b"\0" * 39
        self.assertEqual(self.decode(pcap([ipv6], linktype=101))["skipped_packets"], 1)

    def test_reassembles_out_of_order_repeated_tcp_and_dns_frames(self):
        wire = struct.pack("!H", len(DNS)) + DNS
        frames = [tcp(100, flags=2), tcp(108, wire[7:]), tcp(101, wire[:7]), tcp(101, wire[:7])]
        packets = self.decode(pcap(frames))["packets"]
        stream = tcp_streams(packets)[0]
        self.assertEqual(stream["payload"], wire.hex())
        self.assertEqual(len(stream["segments"]), 3)
        self.assertTrue(stream["syn_seen"])
        self.assertEqual(dns_messages(packets)[0]["wire"], DNS.hex())

    def test_sequence_wrap_and_multiple_dns_messages(self):
        wire = (struct.pack("!H", len(DNS)) + DNS) * 2
        frames = [tcp(0xFFFFFFFA, flags=2), tcp(0xFFFFFFFB, wire[:9]), tcp(4, wire[9:])]
        packets = self.decode(pcap(frames))["packets"]
        self.assertEqual(tcp_streams(packets)[0]["payload"], wire.hex())
        self.assertEqual(len(dns_messages(packets)), 2)

    def test_rejects_conflicting_retransmission_gap_and_initial_gap(self):
        variants = (
            [tcp(100, b"abc"), tcp(101, b"ZZ")],
            [tcp(100, b"abc"), tcp(104, b"d")],
            [tcp(100, flags=2), tcp(102, b"a")],
        )
        for frames in variants:
            with self.subTest(frames=frames), self.assertRaises(PcapError):
                tcp_streams(self.decode(pcap(frames))["packets"])

    def test_rejects_tuple_reuse_but_allows_syn_retransmission(self):
        good = [tcp(100, flags=2), tcp(100, flags=2), tcp(101, b"a")]
        self.assertEqual(tcp_streams(self.decode(pcap(good))["packets"])[0]["payload"], "61")
        bad = good + [tcp(500, flags=2), tcp(501, b"b")]
        with self.assertRaises(PcapError):
            tcp_streams(self.decode(pcap(bad))["packets"])

    def test_rejects_truncated_files_and_snapshot_truncation(self):
        valid = pcap([udp()])
        variants = [valid[:23], valid[:30], valid[:-1], valid + b"\0"]
        damaged = bytearray(valid)
        struct.pack_into("<I", damaged, 36, len(valid) - 40 + 1)
        variants.append(bytes(damaged))
        for raw in variants:
            with self.subTest(length=len(raw)), self.assertRaises(PcapError):
                self.decode(raw)

    def test_rejects_ipv4_fragments_and_malformed_lengths(self):
        variants = []
        for fragment in (1, 0x2000, 0x2001):
            bad = bytearray(udp())
            struct.pack_into("!H", bad, 6, fragment)
            variants.append(bytes(bad))
        bad = bytearray(udp())
        struct.pack_into("!H", bad, 2, 65535)
        variants.append(bytes(bad))
        bad = bytearray(udp())
        struct.pack_into("!H", bad, 24, 65535)
        variants.append(bytes(bad))
        bad = bytearray(tcp(100, b"x"))
        bad[32] = 0xF0
        variants.append(bytes(bad))
        for frame in variants:
            with self.subTest(frame=frame), self.assertRaises(PcapError):
                self.decode(pcap([frame]))

    def test_rejects_partial_and_short_dns(self):
        variants = [tcp(100, b"\0"), tcp(100, b"\0\x0c" + DNS[:-1]),
                    tcp(100, b"\0\x01x")]
        for frame in variants:
            with self.subTest(frame=frame), self.assertRaises(PcapError):
                dns_messages(self.decode(pcap([frame]))["packets"])
        with self.assertRaises(PcapError):
            dns_messages(self.decode(pcap([udp(b"short")]))["packets"])


if __name__ == "__main__":
    unittest.main()

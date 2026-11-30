import socket
import struct
import tempfile
import time
import unittest
from pathlib import Path

from ip_analyser.monitoring import MonitorAnalyzer, MonitorStore, UNRESOLVED_DOMAIN
from ip_analyser.packet_tools import PacketRecord
from ip_analyser.traffic_report import build_report, human_bytes
from test_monitoring import tcp_record


def dns_response(name: str, address: str, number: int, timestamp: float) -> PacketRecord:
    labels = b"".join(bytes([len(part)]) + part.encode() for part in name.split(".")) + b"\x00"
    dns = (struct.pack("!HHHHHH", 7, 0x8180, 1, 1, 0, 0) + labels + struct.pack("!HH", 1, 1)
           + b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(address))
    udp = struct.pack("!HHHH", 53, 53532, 8 + len(dns), 0) + dns
    ethernet = bytes.fromhex("00112233445566778899aabb0800")
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), number, 0, 64, 17, 0,
                     socket.inet_aton("192.168.1.1"), socket.inet_aton("192.168.1.10"))
    frame = ethernet + ip + udp
    return PacketRecord(number, timestamp, "192.168.1.1", "192.168.1.10", "DNS", 53, 53532,
                        len(frame), "", frame)


class TrafficReportTests(unittest.TestCase):
    def setUp(self):
        now = time.time() - 120
        self.records = [
            dns_response("video.example.com", "93.184.216.34", 1, now),
            tcp_record(2, now + 1, 0x18, destination="93.184.216.34", payload=b"x" * 500),
            tcp_record(3, now + 2, 0x18, source="192.168.1.10", destination="8.8.4.4",
                       source_port=50_001, payload=b"y" * 100),
        ]

    def test_domains_come_from_dns_answers_and_unknown_addresses_are_kept_apart(self):
        analysis = MonitorAnalyzer().analyze(self.records)
        domains = {item.domain: item for item in analysis.domains}
        self.assertEqual(domains["video.example.com"].ips, {"93.184.216.34"})
        self.assertEqual(domains["video.example.com"].devices, {"192.168.1.10"})
        self.assertGreater(domains["video.example.com"].bytes, domains[UNRESOLVED_DOMAIN].bytes)

    def test_tls_server_name_labels_a_flow_without_dns(self):
        hello = bytearray(b"\x16\x03\x01\x00\x00\x01\x00\x00\x00" + b"\x03\x03" + b"\x00" * 32 + b"\x00")
        hello += struct.pack("!H", 2) + b"\x13\x01" + b"\x01\x00"
        name = b"cdn.example.org"
        extension = struct.pack("!HHHBH", 0, len(name) + 5, len(name) + 3, 0, len(name)) + name
        hello += struct.pack("!H", len(extension)) + extension
        record = tcp_record(1, time.time(), 0x18, destination="1.1.1.1", payload=bytes(hello))
        analysis = MonitorAnalyzer().analyze([record])
        self.assertEqual([item.domain for item in analysis.domains], ["cdn.example.org"])

    def test_two_tls_names_on_one_address_stay_separate_and_peers_are_not_ranked_as_devices(self):
        def hello(name: bytes) -> bytes:
            body = bytearray(b"\x16\x03\x01\x00\x00\x01\x00\x00\x00" + b"\x03\x03" + b"\x00" * 32 + b"\x00")
            body += struct.pack("!H", 2) + b"\x13\x01" + b"\x01\x00"
            extension = struct.pack("!HHHBH", 0, len(name) + 5, len(name) + 3, 0, len(name)) + name
            return bytes(body + struct.pack("!H", len(extension)) + extension)

        now = time.time()
        analysis = MonitorAnalyzer().analyze([
            tcp_record(1, now, 0x18, destination="1.1.1.1", source_port=50_001, payload=hello(b"one.example")),
            tcp_record(2, now + 1, 0x18, destination="1.1.1.1", source_port=50_002, payload=hello(b"two.example")),
        ])
        self.assertEqual({item.domain for item in analysis.domains}, {"one.example", "two.example"})
        with tempfile.TemporaryDirectory() as folder:
            store = MonitorStore(Path(folder) / "watch.sqlite3")
            try:
                store.save(analysis)
                self.assertEqual([row[0] for row in store.top_devices(1_800)], ["192.168.1.10"])
            finally:
                store.close()

    def test_store_reports_domains_devices_addresses_and_trend(self):
        analysis = MonitorAnalyzer().analyze(self.records)
        with tempfile.TemporaryDirectory() as folder:
            store = MonitorStore(Path(folder) / "watch.sqlite3")
            try:
                store.save(analysis)
                domains = store.top_domains(1_800)
                self.assertEqual(domains[0].domain, "video.example.com")
                self.assertEqual(store.top_devices(1_800)[0][0], "192.168.1.10")
                remote = {address: names for address, _size, names in store.top_remote_ips(1_800)}
                self.assertEqual(remote["93.184.216.34"], ["video.example.com"])
                trend = store.traffic_trend(1_800, bins=6)
                self.assertEqual(len(trend), 6)
                self.assertEqual(sum(size for _start, size, _packets in trend), analysis.byte_count)
                report = build_report(store, "30m")
                self.assertIn("video.example.com", report)
                with self.assertRaises(ValueError):
                    build_report(store, "7d")
                located = build_report(store, "30m", geo=True,
                                       geo_lookup=lambda address: type("G", (), {"label": "Testland"})())
                self.assertIn("Testland", located)
                self.assertNotIn("Testland", report)
            finally:
                store.close()

    def test_human_bytes(self):
        self.assertEqual(human_bytes(512), "512 B")
        self.assertEqual(human_bytes(1536), "1.5 KiB")


if __name__ == "__main__":
    unittest.main()

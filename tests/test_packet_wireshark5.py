import gzip
import json
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from ip_analyser import capture_compress, packet_detail, packet_stats, packet_themes
from ip_analyser.packet_filters import FilterSyntaxError, compile_filter
from ip_analyser.packet_process import ProcessInfo, ProcessMap
from ip_analyser.packet_tools import _parse_packet, _quic_info, read_capture


def frame(src, dst, proto, payload, sport=None):
    mac = bytes.fromhex("001a2b3c4d5e687daa3e912b") + b"\x08\x00"
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, 0x4000, 64, proto, 0,
                     bytes(map(int, src.split("."))), bytes(map(int, dst.split("."))))
    return mac + ip + payload


def udp(sport, dport, payload):
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def tcp(sport, dport, flags, payload=b""):
    return struct.pack("!HHIIBBHHH", sport, dport, 1000, 2000, 0x50, flags, 64240, 0, 0) + payload


def record(number, data, timestamp=None):
    return _parse_packet(data, number, float(number if timestamp is None else timestamp), len(data))


def pcap_bytes(frames):
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for index, data in enumerate(frames):
        out += struct.pack("<IIII", 1700000000 + index, 0, len(data), len(data)) + data
    return out


QUIC_INITIAL = udp(56014, 443, bytes([0xC3, 0, 0, 0, 1, 8]) + b"\0" * 30)
QUIC_SHORT = udp(443, 56014, bytes([0x45]) + b"\0" * 30)


class ThemeTests(unittest.TestCase):
    def test_every_family_has_dark_and_light_or_fallback(self):
        for name in packet_themes.BUILTIN_THEMES:
            for appearance in ("dark", "light"):
                theme = packet_themes.resolve_theme(name, appearance)
                self.assertEqual(theme.dark, appearance == "dark", (name, appearance))

    def test_text_contrast_meets_wcag_aa(self):
        for theme in packet_themes.BUILTIN_THEMES.values():
            self.assertGreaterEqual(packet_themes.contrast_ratio(theme.window, theme.text), 4.5, theme.name)
            self.assertGreaterEqual(packet_themes.contrast_ratio(theme.selection, theme.selection_text), 4.5, theme.name)
            for key in packet_themes.ROW_KEYS:
                background, foreground = packet_themes.row_colours(theme, key)
                self.assertGreaterEqual(packet_themes.contrast_ratio(background, foreground), 4.5, (theme.name, key))

    def test_colour_blind_themes_separate_rows_by_luminance(self):
        for name in ("Protanopia", "Deuteranopia", "Tritanopia"):
            theme = packet_themes.BUILTIN_THEMES[name]
            lums = sorted(packet_themes.relative_luminance(getattr(theme, key)) for key in packet_themes.ROW_KEYS)
            self.assertGreater(min(b - a for a, b in zip(lums, lums[1:])), 0.005, name)

    def test_contrast_levels_raise_text_contrast(self):
        base = packet_themes.BUILTIN_THEMES["Wireshark Dark"]
        levels = [packet_themes.contrast_ratio(packet_themes.apply_contrast(base, n).window,
                                               packet_themes.apply_contrast(base, n).muted) for n in (0, 1, 2)]
        self.assertLess(levels[0], levels[1])
        self.assertLess(levels[1], levels[2])
        with self.assertRaises(ValueError):
            packet_themes.apply_contrast(base, 3)

    def test_jsonc_theme_validation(self):
        text = '{ // comment\n "name": "Mine", "base": "Tokyo Night", "accent": "#112233", /* x */ }'
        theme = packet_themes.parse_theme(text)
        self.assertEqual((theme.name, theme.accent, theme.dark), ("Mine", "#112233", True))
        for bad in ('{"name": "x", "accent": "red"}', '{"name": "../x"}', '{"name": "x", "nope": 1}',
                    '{"name": "x", "base": "missing"}', '[]', '{"name": "x", "dark": "yes"}'):
            with self.assertRaises(ValueError, msg=bad):
                packet_themes.parse_theme(bad)
        with self.assertRaises(ValueError):
            packet_themes.parse_theme('{"name": "x", "pad": "' + "a" * 70_000 + '"}')

    def test_personal_theme_round_trip_and_builtin_name_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            theme = packet_themes.parse_theme('{"name": "Round Trip", "text": "#abcdef"}')
            path = packet_themes.save_personal_theme(theme, Path(folder))
            self.assertEqual(path.suffix, ".jsonc")
            loaded = packet_themes.load_personal_themes(Path(folder))
            self.assertEqual(loaded["Round Trip"].text, "#abcdef")
            with self.assertRaises(ValueError):
                packet_themes.save_personal_theme(packet_themes.BUILTIN_THEMES["Tokyo Night"], Path(folder))

    def test_preferences_clamp_and_ignore_bad_values(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "p.json"
            path.write_text(json.dumps({"theme": "x/../y", "appearance": "neon", "contrast": 9,
                                        "zoom": 5000, "colorize": False, "columns": ["no", 5, "info"]}))
            prefs = packet_themes.load_prefs(path)
            self.assertEqual((prefs.theme, prefs.appearance, prefs.contrast, prefs.zoom, prefs.colorize),
                             (packet_themes.DEFAULT_THEME, "dark", 0, 100, False))
            self.assertEqual(prefs.columns, ("no", "info"))
            packet_themes.save_prefs(prefs, path)
            self.assertEqual(packet_themes.load_prefs(path), prefs)
            path.write_text("not json")
            self.assertEqual(packet_themes.load_prefs(path), packet_themes.ViewerPrefs())


class ProcessTests(unittest.TestCase):
    def test_attribution_matches_port_and_wildcard_listeners(self):
        records = [record(1, frame("192.168.1.5", "8.8.8.8", 17, udp(51000, 53, b"\0" * 12))),
                   record(2, frame("1.2.3.4", "192.168.1.5", 6, tcp(443, 8080, 0x10))),
                   record(3, frame("1.2.3.4", "5.6.7.8", 6, tcp(1, 2, 0x10)))]
        mapping = ProcessMap({("192.168.1.5", 51000): ProcessInfo(10, "resolver"),
                              ("0.0.0.0", 8080): ProcessInfo(20, "server")})
        result = mapping.attribute(records)
        self.assertEqual(result[1], ProcessInfo(10, "resolver"))
        self.assertEqual(result[2], ProcessInfo(20, "server"))
        self.assertNotIn(3, result)


class StatsTests(unittest.TestCase):
    def setUp(self):
        self.records = [
            record(1, frame("10.0.0.1", "10.0.0.2", 6, tcp(40000, 443, 0x02)), 100.0),
            record(2, frame("10.0.0.2", "10.0.0.1", 6, tcp(443, 40000, 0x12)), 100.5),
            record(3, frame("10.0.0.1", "8.8.8.8", 17, udp(5000, 53, b"\0" * 12)), 102.0),
            record(4, frame("10.0.0.1", "10.0.0.2", 17, QUIC_INITIAL), 103.0),
        ]

    def test_delta_times(self):
        deltas = packet_stats.delta_times(self.records)
        self.assertEqual([deltas[n] for n in (1, 2, 3, 4)], [0.0, 0.5, 1.5, 1.0])
        self.assertEqual(packet_stats.delta_text(1.5), "1.500000")

    def test_distribution_and_filter_round_trip(self):
        rows = packet_stats.distribution(self.records, ("protocol", "source"))
        self.assertEqual(sum(row.count for row in rows), 4)
        self.assertAlmostEqual(sum(row.percent for row in rows), 100.0)
        for row in rows:
            expression = packet_stats.filter_for_row(("protocol", "source"), row.values)
            matched = [r for r in self.records if compile_filter(expression)(r)]
            self.assertEqual(len(matched), row.count, expression)
        with self.assertRaises(ValueError):
            packet_stats.distribution(self.records, ("protocol",) * 2)
        with self.assertRaises(ValueError):
            packet_stats.distribution(self.records, tuple(packet_stats.DISTRIBUTION_FIELDS)[:5])
        only_dns = packet_stats.distribution(self.records, ("protocol",), "dns")
        self.assertEqual([(r.values, r.count) for r in only_dns], [(("DNS",), 1)])

    def test_io_series_sma_and_ewma(self):
        series = packet_stats.io_series(self.records, 1.0, "packets", "sma", window=2)
        self.assertEqual([round(value, 3) for _t, value, _a in series], [2.0, 0.0, 1.0, 1.0])
        self.assertEqual([round(avg, 3) for _t, _v, avg in series], [2.0, 1.0, 0.5, 1.0])
        ewma = packet_stats.io_series(self.records, 1.0, "packets", "ewma", alpha=0.5)
        self.assertEqual([round(avg, 3) for _t, _v, avg in ewma], [2.0, 1.0, 1.0, 1.0])
        with self.assertRaises(ValueError):
            packet_stats.io_series(self.records, 0.0001)

    def test_tags_reject_control_characters_and_limit_length(self):
        tags = packet_stats.PacketTags()
        self.assertEqual(tags.set(1, "\u202e evil\x00 \U0001F988 shark\n"), "evil \U0001F988 shark")
        with self.assertRaises(ValueError):
            tags.set(2, " \t ")
        self.assertEqual(len(packet_stats.clean_tag("x" * 500)), packet_stats.MAX_TAG_LENGTH)
        self.assertTrue(packet_stats.is_url_tag("https://example.com/a"))
        self.assertFalse(packet_stats.is_url_tag("javascript:alert(1)"))

    def test_csv_bom_formula_neutralising_and_processes(self):
        tagged = {1: "=HYPERLINK(\"x\")", 2: "\tcmd"}
        data = packet_stats.packets_csv(self.records, {1: ProcessInfo(7, "chrome.exe")}, tagged, bom=True)
        self.assertTrue(data.startswith(b"\xef\xbb\xbf"))
        text = data.decode("utf-8-sig")
        self.assertIn("'=HYPERLINK", text)
        self.assertIn("'\tcmd", text)
        self.assertIn("chrome.exe", text)
        self.assertFalse(packet_stats.packets_csv(self.records).startswith(b"\xef\xbb\xbf"))

    def test_display_protocol_and_info(self):
        tls_payload = bytes([22, 3, 3, 0, 5, 1, 0, 0, 0, 0])
        tls = record(1, frame("10.0.0.1", "10.0.0.2", 6, tcp(40000, 443, 0x18, tls_payload)))
        self.assertEqual(packet_stats.display_protocol_info(tls), ("TLS", "Handshake, Client Hello"))
        name = b"\x03www\x06google\x03com\x00"
        query = struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + name + b"\0\1\0\1"
        dns = record(2, frame("10.0.0.1", "8.8.8.8", 17, udp(5000, 53, query)))
        self.assertEqual(packet_stats.display_protocol_info(dns), ("DNS", "Standard query www.google.com"))


class DetailTests(unittest.TestCase):
    def test_layers_and_byte_ranges_for_quic(self):
        packet = record(1, frame("192.168.1.101", "142.250.190.78", 17, QUIC_INITIAL))
        layers = packet_detail.packet_layers(packet)
        titles = [layer.title.split(",")[0] for layer in layers]
        self.assertEqual(titles[1:], ["Ethernet II", "Internet Protocol Version 4", "User Datagram Protocol", "QUIC IETF"])
        ethernet = layers[1]
        self.assertEqual(ethernet.byte_range, (0, 14))
        self.assertEqual(ethernet.children[0].byte_range, (0, 6))
        for layer in layers:
            start, end = layer.byte_range
            self.assertTrue(0 <= start < end <= len(packet.preview))

    def test_hex_dump_layout(self):
        dump = packet_detail.hex_dump(bytes(range(32, 52)))
        first, second = dump.splitlines()
        self.assertTrue(first.startswith("0000  20 21 22 23 24 25 26 27  28 29 2a 2b"))
        self.assertEqual(first[packet_detail.ASCII_START:], " !\"#$%&'()*+,-./")
        self.assertEqual(first[packet_detail.hex_column(8):packet_detail.hex_column(8) + 2], "28")
        self.assertEqual(second[packet_detail.ascii_column(16):], "0123"[:4])


class QuicAndFilterTests(unittest.TestCase):
    def test_quic_labels_use_header_bits_only(self):
        initial = record(1, frame("1.1.1.1", "2.2.2.2", 17, QUIC_INITIAL))
        short = record(2, frame("2.2.2.2", "1.1.1.1", 17, QUIC_SHORT))
        self.assertEqual((initial.protocol, initial.info), ("QUIC", "Initial, version 1"))
        self.assertEqual((short.protocol, short.info), ("QUIC", "Protected Payload (1-RTT)"))
        plain = record(3, frame("1.1.1.1", "2.2.2.2", 17, udp(1000, 443, bytes([0x01]) + b"\0" * 20)))
        self.assertEqual(plain.protocol, "UDP")
        self.assertEqual(_quic_info(bytes([0xC0, 0, 0, 0, 0, 0])), "Version Negotiation")
        self.assertEqual(_quic_info(bytes([0xD0, 0x6B, 0x33, 0x43, 0xCF])), "0-RTT, version 2")
        self.assertTrue(compile_filter("quic")(initial))
        self.assertFalse(compile_filter("quic")(plain))

    def test_english_operators_and_curly_quotes(self):
        dns = record(1, frame("1.1.1.1", "8.8.8.8", 17, udp(5000, 53, b"\0" * 12)))
        self.assertTrue(compile_filter("DNS AND NOT tcp")(dns))
        self.assertTrue(compile_filter("tcp Or udp")(dns))
        self.assertFalse(compile_filter("not dns")(dns))
        self.assertTrue(compile_filter("protocol == \u201cdns\u201d")(dns))
        with self.assertRaises(FilterSyntaxError):
            compile_filter("dns and")


class CompressionTests(unittest.TestCase):
    def test_gzip_round_trip_and_read_capture(self):
        frames = [frame("1.1.1.1", "2.2.2.2", 17, udp(1, 2, b"x"))]
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "a.pcap"
            source.write_bytes(pcap_bytes(frames))
            target = Path(folder) / "copy.pcap.gz"
            capture_compress.save_capture_copy(source, target)
            self.assertEqual(gzip.decompress(target.read_bytes()), source.read_bytes())
            self.assertEqual(len(read_capture(target)), 1)

    def test_zstd_reports_missing_backend(self):
        with patch.object(capture_compress, "zstd_backend", return_value=""):
            with self.assertRaises(RuntimeError):
                capture_compress.zstd_compress(b"abc")
            with tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / "x.pcap.zst"
                path.write_bytes(b"\x28\xb5\x2f\xfd")
                with self.assertRaises(RuntimeError):
                    read_capture(path)

    def test_zstd_level_bounds(self):
        for level in (0, 20, True):
            with self.assertRaises(ValueError):
                capture_compress.zstd_compress(b"abc", level)

    @unittest.skipUnless(capture_compress.zstd_backend(), "no Zstandard backend available")
    def test_zstd_round_trip_and_bound(self):
        data = pcap_bytes([frame("1.1.1.1", "2.2.2.2", 17, udp(1, 2, b"x"))])
        packed = capture_compress.zstd_compress(data, 3)
        self.assertEqual(capture_compress.zstd_decompress(packed, 1 << 20), data)
        with self.assertRaises(ValueError):
            capture_compress.zstd_decompress(capture_compress.zstd_compress(b"\0" * 100_000), 1_000)


if __name__ == "__main__":
    unittest.main()

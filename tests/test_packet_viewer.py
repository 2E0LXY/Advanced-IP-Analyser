import struct
import tempfile
import tkinter as tk
import unittest
from pathlib import Path
from tkinter import ttk

from ip_analyser.packet_themes import BUILTIN_THEMES, load_prefs
from ip_analyser.packet_tools import _parse_packet
from ip_analyser.packet_viewer import PacketViewer


def _frame(src, dst, proto, payload):
    mac = bytes.fromhex("001a2b3c4d5e687daa3e912b") + b"\x08\x00"
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, 0x4000, 64, proto, 0,
                     bytes(map(int, src.split("."))), bytes(map(int, dst.split("."))))
    return mac + ip + payload


def _udp(sport, dport, payload):
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def _records():
    quic = _udp(56014, 443, bytes([0xC3, 0, 0, 0, 1, 8]) + b"\0" * 30)
    dns = _udp(5000, 53, struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\x03www\x06google\x03com\x00\0\1\0\1")
    frames = [_frame("10.0.0.1", "8.8.8.8", 17, dns), _frame("10.0.0.1", "10.0.0.2", 17, quic)] * 5
    return [_parse_packet(data, index + 1, 1.0 + index * 0.1, len(data)) for index, data in enumerate(frames)]


class PacketViewerTests(unittest.TestCase):
    def setUp(self):
        try:
            self.root = tk.Tk()
        except tk.TclError as error:
            self.skipTest(f"no display available: {error}")
        self.root.withdraw()
        ttk.Style(self.root).theme_use("clam")
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.prefs = Path(self.folder.name) / "prefs.json"
        self.viewer = PacketViewer(self.root, Path("sample.pcap"), _records(), prefs_path=self.prefs,
                                   theme_dir=Path(self.folder.name) / "themes")
        self.viewer.pack(fill="both", expand=True)
        self.root.update()
        self.addCleanup(self.root.destroy)

    def test_rows_colours_and_display_info(self):
        viewer = self.viewer
        self.assertEqual(len(viewer.table.get_children()), 10)
        first, second = viewer.table.get_children()[:2]
        self.assertEqual(viewer.table.set(first, "protocol"), "DNS")
        self.assertEqual(viewer.table.set(first, "info"), "Standard query www.google.com")
        self.assertEqual(viewer.table.set(second, "info"), "Initial, version 1")
        self.assertIn("row_dns", viewer.table.item(first, "tags"))
        self.assertIn("row_quic", viewer.table.item(second, "tags"))
        self.assertTrue(viewer.table.tag_configure("row_quic", "background"))

    def test_filter_valid_invalid_and_placeholder(self):
        viewer = self.viewer
        self.assertTrue(viewer._placeholder_active)
        viewer.set_filter("quic")
        self.assertEqual(len(viewer.table.get_children()), 5)
        viewer.set_filter("")
        self.assertEqual(len(viewer.table.get_children()), 10)
        viewer._placeholder_active = False
        viewer.filter_text.set("dns and")
        self.assertFalse(viewer.apply_filter())
        self.assertEqual(str(viewer.filter_entry.cget("background")), viewer.theme.entry_bad)
        self.assertEqual(len(viewer.table.get_children()), 10)

    def test_selection_fills_details_hex_and_highlights_bytes(self):
        viewer = self.viewer
        viewer.table.selection_set(viewer.table.get_children()[1])
        self.root.update()
        titles = [viewer.details.item(item, "text") for item in viewer.details.get_children()]
        self.assertTrue(titles[0].startswith("Frame 2"))
        self.assertTrue(any(t.startswith("QUIC IETF") for t in titles))
        self.assertTrue(viewer.hex.get("1.0", "end").startswith("0000  00 1a 2b 3c"))
        udp = next(i for i in viewer.details.get_children() if viewer.details.item(i, "text").startswith("User Datagram"))
        viewer.details.selection_set(udp)
        self.root.update()
        self.assertTrue(viewer.hex.tag_ranges("range"))

    def test_tags_go_to_and_find(self):
        viewer = self.viewer
        viewer.table.selection_set(viewer.table.get_children()[0])
        viewer.tags.set(1, "\U0001F988 first")
        viewer._refresh_row(viewer.selected_record())
        self.assertIn("first", viewer.table.set(viewer.table.get_children()[0], "tag"))
        viewer._find_text = "initial"
        viewer.find_next(from_start=True)
        self.assertEqual(viewer.selected_record().number, 2)
        viewer.find_next()
        self.assertEqual(viewer.selected_record().number, 4)
        viewer._jump(-1)
        self.assertEqual(viewer.selected_record().number, 10)

    def test_theme_appearance_zoom_persist(self):
        viewer = self.viewer
        viewer.theme_var.set("Tokyo Night")
        viewer._change_theme()
        self.assertEqual(viewer.theme.name, "Tokyo Night")
        viewer.appearance_var.set("light")
        viewer._change_appearance()
        self.assertFalse(viewer.theme.dark)
        viewer.set_zoom(5000)
        self.assertEqual(viewer.zoom, 300)
        viewer.set_zoom(10)
        self.assertEqual(viewer.zoom, 50)
        saved = load_prefs(self.prefs)
        self.assertEqual((saved.theme, saved.appearance, saved.zoom), ("Tokyo Night", "light", 50))
        for name in BUILTIN_THEMES:
            viewer.theme_var.set(name)
            viewer.apply_theme()

    def test_columns_and_sort(self):
        viewer = self.viewer
        viewer.column_vars["delta"].set(True)
        viewer._change_columns()
        self.assertIn("delta", [str(c) for c in viewer.table["displaycolumns"]])
        viewer.sort_by("no")
        viewer.sort_by("no")
        self.assertEqual(viewer.shown[0].number, 10)

    def test_graph_draws_without_error_for_empty_and_filtered(self):
        viewer = self.viewer
        viewer.io_average.set("ewma")
        viewer.draw_graph()
        viewer.set_filter("arp")
        viewer.draw_graph()
        self.assertEqual(len(viewer.shown), 0)


if __name__ == "__main__":
    unittest.main()

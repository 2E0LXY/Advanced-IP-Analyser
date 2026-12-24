# Built-in packet analysis

Advanced IP Analyser includes a small cross-platform packet engine. Wireshark,
tcpdump, tshark, libpcap, and third-party Python packet libraries are not required.

## Live capture

On Debian, live capture uses Linux `AF_PACKET` raw sockets. The application always limits a
capture to explicitly selected IP addresses, an optional selected service port,
1–300 seconds, and at most 100,000 packets. It writes standard Ethernet PCAP.

The desktop and CLI try the capture as the current user first. If Debian denies
raw-socket access, an installed, root-owned, non-writable helper is started through
PolicyKit. The helper accepts only fixed validated options and verifies that its
output is a single-link regular file owned by the requesting user before writing.
The main application is never relaunched as root.

On Windows, live capture uses Microsoft Packet Monitor (`pktmon`), included with
supported Windows 10/11 installations. The temporary 64-MiB-bounded all-adapter
ETL capture is converted locally, filtered to the explicitly selected host and
optional port, and rewritten as a bounded PCAP before the viewer can display or
save it. Temporary unfiltered ETL/PCAPNG files are deleted. Windows may require
administrator rights to start Packet Monitor. If separately installed,
Npcap/Wireshark `dumpcap` or TShark can be selected as an optional per-interface
fallback; the application does not bundle them or a custom kernel driver.

## Saved captures

The reader accepts classic PCAP and PCAPNG using Ethernet link type 1, including
gzip-compressed (`.gz`) and Zstandard-compressed (`.zst`) files. Analysis is bounded to 512 MiB expanded data, 100,000
packets, and 262,144 bytes per packet record. Selected-host and port filters are
applied in-process.

The viewer summarizes Ethernet, VLAN, IPv4, IPv6, ARP, TCP, UDP, DNS, ICMP,
ICMPv6, GRE, ESP, AH, and OSPF metadata. It shows only the first 512 bytes of a
packet in the byte preview. A bounded parser provides IP/CIDR, port, DNS, HTTP,
TLS, TCP flag, frame-length, comparison, text, regular-expression, and boolean
display filters. See [DISPLAY_FILTERS.md](DISPLAY_FILTERS.md).

The Network Security Monitor extends the same engine to captures up to 24 hours with local
session history, timelines, flows, DNS activity, device baselines, TCP diagnostics,
findings, alerts, and reports. Passive Wi-Fi Watch separately handles radiotap PCAP
from a temporary monitor-mode interface. Neither feature requires Wireshark.

## Packet viewer (Wireshark 5.0 style)

The viewer follows the Wireshark 5.0 layout: menu bar, toolbar, display-filter bar
(**Ctrl+/**), colour-coded packet list, protocol details tree, hex pane with byte
highlighting for the selected field, and an I/O graph.

| Feature | Notes |
| --- | --- |
| Themes | 16 built-in themes (Wireshark, High Contrast, Protanopia, Deuteranopia, Tritanopia, Solarized, Catppuccin, Tokyo Night) in dark and light where a pair exists; **View ▸ Appearance** (Dark, Light, System) and **Contrast** (Normal, Higher, Highest); row text always keeps at least 4.5:1 contrast. |
| Personal themes | JSON-with-comments files in `~/.config/advanced-ip-analyser/themes/*.jsonc` (64 KiB maximum, `#rrggbb` colours, optional `"base"`). **Tools ▸ Theme designer** edits and saves them. |
| Zoom | **Ctrl++**, **Ctrl+-**, **Ctrl+0**, 50–300 %. Theme, appearance, contrast, zoom and columns are remembered. |
| Delta, PID, Proc Name, Tag columns | Delta is the time since the previous captured packet. PID and process name come from a snapshot of this computer's open sockets and are filled in automatically for captures made inside the app (**Capture ▸ Resolve process**); they are not stored in the capture and do not apply to captures made elsewhere. Only PID and name are shown. |
| Packet tags | Text, emoji or a web link (**Ctrl+T**); control and bidirectional-override characters are removed and links open only after confirmation. Tags are not written back to the capture. |
| Distribution | **Statistics ▸ Distribution** counts packets by up to four fields with an optional display filter; double-click a row to filter the list to it. |
| I/O graph | Packets/s or bytes/s with no average, simple moving average (SMA) or exponentially weighted moving average (EWMA); automatic or fixed interval. |
| CSV export | UTF-8 with an optional byte order mark (Excel needs it for non-ASCII text); cells that could run as spreadsheet formulas are neutralised. |
| Zstandard | `.pcap.zst` and `.pcapng.zst` can be opened and saved. This needs Python 3.14 or the `zstd` command-line tool; without either, the viewer reports that Zstandard is unavailable. |
| QUIC | UDP/443 traffic with the QUIC fixed bit is labelled QUIC (Initial, 0-RTT, Handshake, Retry, Version Negotiation or 1-RTT) from unencrypted header bits only. |

## Deliberate limits

This is a focused network-inventory companion, not a replacement for every
Wireshark feature. It does not decrypt encrypted traffic, reconstruct streams,
decode hundreds of application protocols, reconstruct application objects, decrypt
TLS or QUIC, decode HTTP/3, or edit/inject packets. Captures can be saved and inspected with another tool if deeper
forensics are required.

Capture only traffic you own or are authorized to inspect.

"""Protocol detail tree and hex dump for the packet viewer (decoded from the stored preview bytes)."""

from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass, field

from .packet_tools import PacketRecord, _quic_info

HEX_START = 6
ASCII_START = 56


@dataclass(slots=True)
class Layer:
    title: str
    children: list["Layer"] = field(default_factory=list)
    byte_range: tuple[int, int] | None = None  # [start, end) in the preview bytes


def _mac(data: bytes) -> str:
    return ":".join(f"{b:02x}" for b in data)


def _leaf(title: str, start: int, end: int) -> Layer:
    return Layer(title, [], (start, end))


_TCP_FLAGS = (("FIN", 0x01), ("SYN", 0x02), ("RST", 0x04), ("PSH", 0x08), ("ACK", 0x10), ("URG", 0x20))
_ETHER_NAMES = {0x0800: "IPv4", 0x86DD: "IPv6", 0x0806: "ARP", 0x8100: "802.1Q VLAN"}
_IP_NAMES = {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6", 47: "GRE", 50: "ESP", 51: "AH", 89: "OSPF"}


def packet_layers(record: PacketRecord) -> list[Layer]:
    data = record.preview
    shown = len(data)
    frame = Layer(
        f"Frame {record.number}: {record.length} bytes on wire ({record.length * 8} bits), "
        f"{shown} bytes stored for display", [
            Layer(f"Arrival time: {record.time_text}"),
            Layer(f"Frame number: {record.number}"),
            Layer(f"Frame length: {record.length} bytes"),
            Layer(f"Stored preview: {shown} bytes" + (" (truncated)" if record.length > shown else "")),
            Layer(f"Protocol: {record.protocol}"),
        ], (0, shown))
    layers = [frame]
    offset = 0
    ether_type = 0
    if len(data) >= 14:
        ether_type = struct.unpack("!H", data[12:14])[0]
        layers.append(Layer(
            f"Ethernet II, Src: {_mac(data[6:12])}, Dst: {_mac(data[0:6])}", [
                _leaf(f"Destination: {_mac(data[0:6])}", 0, 6),
                _leaf(f"Source: {_mac(data[6:12])}", 6, 12),
                _leaf(f"Type: {_ETHER_NAMES.get(ether_type, 'Unknown')} (0x{ether_type:04x})", 12, 14),
            ], (0, 14)))
        offset = 14
        for _ in range(2):
            if ether_type not in {0x8100, 0x88A8} or len(data) < offset + 4:
                break
            tci, inner = struct.unpack("!HH", data[offset:offset + 4])
            layers.append(Layer(f"802.1Q Virtual LAN, PRI: {tci >> 13}, ID: {tci & 0x0FFF}", [
                _leaf(f"Priority: {tci >> 13}", offset, offset + 2),
                _leaf(f"VLAN ID: {tci & 0x0FFF}", offset, offset + 2),
                _leaf(f"Type: {_ETHER_NAMES.get(inner, 'Unknown')} (0x{inner:04x})", offset + 2, offset + 4),
            ], (offset, offset + 4)))
            ether_type = inner
            offset += 4
    transport = -1
    payload = offset
    if ether_type == 0x0800 and len(data) >= offset + 20 and (data[offset] & 0x0F) >= 5:
        ihl = (data[offset] & 0x0F) * 4
        if len(data) >= offset + ihl:
            src = ipaddress.ip_address(data[offset + 12:offset + 16])
            dst = ipaddress.ip_address(data[offset + 16:offset + 20])
            total, ident, flags_frag = struct.unpack("!HHH", data[offset + 2:offset + 8])
            ttl, proto, checksum = data[offset + 8], data[offset + 9], struct.unpack("!H", data[offset + 10:offset + 12])[0]
            layers.append(Layer(f"Internet Protocol Version 4, Src: {src}, Dst: {dst}", [
                _leaf("Version: 4", offset, offset + 1),
                _leaf(f"Header length: {ihl} bytes", offset, offset + 1),
                _leaf(f"Differentiated services: 0x{data[offset + 1]:02x}", offset + 1, offset + 2),
                _leaf(f"Total length: {total}", offset + 2, offset + 4),
                _leaf(f"Identification: 0x{ident:04x} ({ident})", offset + 4, offset + 6),
                _leaf(f"Flags: 0x{flags_frag >> 13:x}" + (", Don't fragment" if flags_frag & 0x4000 else "")
                      + (", More fragments" if flags_frag & 0x2000 else ""), offset + 6, offset + 8),
                _leaf(f"Fragment offset: {(flags_frag & 0x1FFF) * 8}", offset + 6, offset + 8),
                _leaf(f"Time to live: {ttl}", offset + 8, offset + 9),
                _leaf(f"Protocol: {_IP_NAMES.get(proto, 'Other')} ({proto})", offset + 9, offset + 10),
                _leaf(f"Header checksum: 0x{checksum:04x}", offset + 10, offset + 12),
                _leaf(f"Source address: {src}", offset + 12, offset + 16),
                _leaf(f"Destination address: {dst}", offset + 16, offset + 20),
            ], (offset, offset + ihl)))
            payload = offset + ihl
            transport = -1 if flags_frag & 0x1FFF else proto
    elif ether_type == 0x86DD and len(data) >= offset + 40:
        src = ipaddress.ip_address(data[offset + 8:offset + 24])
        dst = ipaddress.ip_address(data[offset + 24:offset + 40])
        word = struct.unpack("!I", data[offset:offset + 4])[0]
        plen, nxt, hop = struct.unpack("!HBB", data[offset + 4:offset + 8])
        layers.append(Layer(f"Internet Protocol Version 6, Src: {src}, Dst: {dst}", [
            _leaf("Version: 6", offset, offset + 1),
            _leaf(f"Traffic class: 0x{(word >> 20) & 0xFF:02x}", offset, offset + 2),
            _leaf(f"Flow label: 0x{word & 0xFFFFF:05x}", offset + 1, offset + 4),
            _leaf(f"Payload length: {plen}", offset + 4, offset + 6),
            _leaf(f"Next header: {_IP_NAMES.get(nxt, 'Other')} ({nxt})", offset + 6, offset + 7),
            _leaf(f"Hop limit: {hop}", offset + 7, offset + 8),
            _leaf(f"Source address: {src}", offset + 8, offset + 24),
            _leaf(f"Destination address: {dst}", offset + 24, offset + 40),
        ], (offset, offset + 40)))
        payload = offset + 40
        transport = nxt
        for _ in range(8):
            if transport in {0, 43, 60} and len(data) >= payload + 2:
                transport, payload = data[payload], payload + (data[payload + 1] + 1) * 8
            elif transport == 44 and len(data) >= payload + 8:
                transport, payload = data[payload], payload + 8
            else:
                break
    elif ether_type == 0x0806 and len(data) >= offset + 28:
        op = struct.unpack("!H", data[offset + 6:offset + 8])[0]
        layers.append(Layer(f"Address Resolution Protocol ({'request' if op == 1 else 'reply' if op == 2 else op})", [
            _leaf(f"Opcode: {op}", offset + 6, offset + 8),
            _leaf(f"Sender MAC: {_mac(data[offset + 8:offset + 14])}", offset + 8, offset + 14),
            _leaf(f"Sender IP: {ipaddress.ip_address(data[offset + 14:offset + 18])}", offset + 14, offset + 18),
            _leaf(f"Target MAC: {_mac(data[offset + 18:offset + 24])}", offset + 18, offset + 24),
            _leaf(f"Target IP: {ipaddress.ip_address(data[offset + 24:offset + 28])}", offset + 24, offset + 28),
        ], (offset, offset + 28)))
    if transport == 6 and len(data) >= payload + 20:
        sport, dport, seq, ack = struct.unpack("!HHII", data[payload:payload + 12])
        header = ((data[payload + 12] >> 4) & 0xF) * 4
        flags = data[payload + 13]
        window, checksum, urgent = struct.unpack("!HHH", data[payload + 14:payload + 20])
        names = ", ".join(name for name, bit in _TCP_FLAGS if flags & bit) or "none"
        layers.append(Layer(f"Transmission Control Protocol, Src Port: {sport}, Dst Port: {dport}, Seq: {seq}", [
            _leaf(f"Source port: {sport}", payload, payload + 2),
            _leaf(f"Destination port: {dport}", payload + 2, payload + 4),
            _leaf(f"Sequence number: {seq}", payload + 4, payload + 8),
            _leaf(f"Acknowledgment number: {ack}", payload + 8, payload + 12),
            _leaf(f"Header length: {header} bytes", payload + 12, payload + 13),
            _leaf(f"Flags: 0x{flags:03x} ({names})", payload + 13, payload + 14),
            _leaf(f"Window: {window}", payload + 14, payload + 16),
            _leaf(f"Checksum: 0x{checksum:04x}", payload + 16, payload + 18),
            _leaf(f"Urgent pointer: {urgent}", payload + 18, payload + 20),
        ], (payload, payload + max(20, header))))
        app = payload + max(20, header)
        if len(data) >= app + 6 and data[app] in {20, 21, 22, 23} and data[app + 1] == 3:
            kinds = {20: "Change Cipher Spec", 21: "Alert", 22: "Handshake", 23: "Application Data"}
            children = [_leaf(f"Content type: {kinds[data[app]]} ({data[app]})", app, app + 1),
                        _leaf(f"Version: 0x{struct.unpack('!H', data[app + 1:app + 3])[0]:04x}", app + 1, app + 3),
                        _leaf(f"Length: {struct.unpack('!H', data[app + 3:app + 5])[0]}", app + 3, app + 5)]
            if data[app] == 22:
                children.append(_leaf(f"Handshake type: {data[app + 5]}", app + 5, app + 6))
            layers.append(Layer(f"Transport Layer Security, {kinds[data[app]]}", children, (app, min(len(data), app + 5))))
    elif transport == 17 and len(data) >= payload + 8:
        sport, dport, length, checksum = struct.unpack("!HHHH", data[payload:payload + 8])
        layers.append(Layer(f"User Datagram Protocol, Src Port: {sport}, Dst Port: {dport}", [
            _leaf(f"Source port: {sport}", payload, payload + 2),
            _leaf(f"Destination port: {dport}", payload + 2, payload + 4),
            _leaf(f"Length: {length}", payload + 4, payload + 6),
            _leaf(f"Checksum: 0x{checksum:04x}", payload + 6, payload + 8),
        ], (payload, payload + 8)))
        quic = payload + 8
        if 443 in (sport, dport) and len(data) > quic and data[quic] & 0x40:
            long_header = bool(data[quic] & 0x80)
            layers.append(Layer(f"QUIC IETF, {_quic_info(data[quic:])}", [
                _leaf(f"Header form: {'Long' if long_header else 'Short'} header", quic, quic + 1),
                _leaf("Fixed bit: 1", quic, quic + 1),
                Layer("Payload is encrypted; this viewer does not decrypt QUIC or decode HTTP/3"),
            ], (quic, min(len(data), quic + (5 if long_header else 1)))))
    elif transport in {1, 58} and len(data) >= payload + 4:
        layers.append(Layer(f"Internet Control Message Protocol{'v6' if transport == 58 else ''}", [
            _leaf(f"Type: {data[payload]}", payload, payload + 1),
            _leaf(f"Code: {data[payload + 1]}", payload + 1, payload + 2),
            _leaf(f"Checksum: 0x{struct.unpack('!H', data[payload + 2:payload + 4])[0]:04x}", payload + 2, payload + 4),
        ], (payload, payload + 4)))
    return layers


def hex_dump(data: bytes) -> str:
    lines = []
    for start in range(0, len(data), 16):
        chunk = data[start:start + 16]
        left = " ".join(f"{b:02x}" for b in chunk[:8])
        right = " ".join(f"{b:02x}" for b in chunk[8:])
        hex_part = f"{left}  {right}".ljust(48)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{start:04x}  {hex_part}  {ascii_part}")
    return "\n".join(lines)


def hex_column(index: int) -> int:
    """Column of the first hex digit of byte *index* within its dump line."""
    within = index % 16
    return HEX_START + within * 3 + (1 if within >= 8 else 0)


def ascii_column(index: int) -> int:
    return ASCII_START + index % 16


def quic_summary(record: PacketRecord) -> str:
    return record.info if record.protocol == "QUIC" else ""

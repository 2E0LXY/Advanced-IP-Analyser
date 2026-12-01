"""Traffic intelligence report built from stored Network Security Monitor sessions.

Everything is computed locally from capture data the user already stored. Public IP
location and network-owner lookups are off unless explicitly requested, because they
send the addresses to a third-party service.
"""
from __future__ import annotations

import time
from pathlib import Path

from .connections import locate_address
from .monitoring import MonitorStore

WINDOWS = {"30m": 1_800, "1h": 3_600, "24h": 86_400}
_UNITS = ("B", "KiB", "MiB", "GiB", "TiB")


def human_bytes(value: float) -> str:
    size = float(max(0, value))
    for unit in _UNITS:
        if size < 1024 or unit == _UNITS[-1]:
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TiB"


def _bar(value: int, peak: int, width: int = 20) -> str:
    return "#" * (round(width * value / peak) if peak else 0)


def build_report(store: MonitorStore, window: str = "1h", limit: int = 10,
                 geo: bool = False, geo_lookup=locate_address) -> str:
    if window not in WINDOWS:
        raise ValueError(f"window must be one of {', '.join(WINDOWS)}")
    seconds = WINDOWS[window]
    lines = [f"Traffic report: last {window}"]
    trend = store.traffic_trend(seconds, bins=12)
    peak = max((size for _start, size, _packets in trend), default=0)
    lines.append("\nTrend (oldest first)")
    for start, size, packets in trend:
        stamp = time.strftime("%H:%M" if seconds <= 86_400 else "%d %H:%M", time.localtime(start))
        lines.append(f"  {stamp}  {human_bytes(size):>10}  {packets:>8} pkts  {_bar(size, peak)}")
    domains = store.top_domains(seconds, limit)
    lines.append("\nTop domains")
    lines += [f"  {item.domain}  {human_bytes(item.bytes)}  {item.connections} connections  "
              f"{len(item.ips)} addresses  {len(item.devices)} devices" for item in domains] or ["  none stored"]
    devices = store.top_devices(seconds, limit)
    lines.append("\nTop devices")
    lines += [f"  {address}  sent {human_bytes(sent)}  received {human_bytes(received)}"
              for address, sent, received in devices] or ["  none stored"]
    remote = store.top_remote_ips(seconds, limit)
    lines.append("\nTop public addresses" + (" (with location lookup)" if geo else ""))
    for address, size, names in remote:
        detail = ", ".join(names) or "no name seen"
        if geo:
            try:
                detail += f"; {geo_lookup(address).label}"
            except (OSError, ValueError):
                detail += "; location unavailable"
        lines.append(f"  {address}  {human_bytes(size)}  {detail}")
    if not remote:
        lines.append("  none stored")
    return "\n".join(lines)


def default_store_path() -> Path:
    return Path.home() / ".local" / "share" / "advanced-ip-analyser" / "network-watch.sqlite3"

"""Delta times, field distribution, I/O series, packet tags and CSV export."""

from __future__ import annotations

import csv
import io
import ipaddress
import re
from collections import Counter
from dataclasses import dataclass

from .packet_filters import compile_filter, packet_fields
from .packet_process import ProcessInfo
from .packet_tools import PacketRecord
from .wifi_tools import spreadsheet_safe_cell

MAX_IO_BINS = 10_000
MAX_TAGS = 10_000
MAX_TAG_LENGTH = 120
MAX_DISTRIBUTION_FIELDS = 4
LENGTH_BUCKET = 200
DISTRIBUTION_FIELDS = {
    "protocol": "Protocol", "source": "Source address", "destination": "Destination address",
    "sport": "Source port", "dport": "Destination port", "length": "Length (200-byte buckets)",
    "process": "Process name",
}


_TLS_HANDSHAKES = {1: "Client Hello", 2: "Server Hello", 4: "New Session Ticket", 11: "Certificate",
                   12: "Server Key Exchange", 14: "Server Hello Done", 15: "Certificate Verify",
                   16: "Client Key Exchange", 20: "Finished"}


def display_protocol_info(record: PacketRecord) -> tuple[str, str]:
    """Protocol and info for display: promotes TCP carrying TLS/HTTP and describes DNS queries."""
    fields = packet_fields(record)
    protocol, info = record.protocol, record.info
    names = fields.values
    if protocol == "TCP" and "tls" in fields.protocols:
        protocol = "TLS"
        kind = names.get("tls.handshake.type", (None,))[0]
        info = f"Handshake, {_TLS_HANDSHAKES.get(kind, f'type {kind}')}" if kind is not None else "Application Data / record"
    elif protocol == "TCP" and "http" in fields.protocols:
        protocol = "HTTP"
        if "http.request.method" in names:
            info = f"{names['http.request.method'][0]} {names.get('http.request.uri', ('',))[0]}"
        elif "http.response.code" in names:
            info = f"Response {names['http.response.code'][0]}"
    elif protocol in {"DNS", "mDNS"} and "dns.qry.name" in names:
        response = names.get("dns.flags.response", (0,))[0]
        info = f"Standard query{' response' if response else ''} {names['dns.qry.name'][0]}"
    return protocol, info


def delta_times(records: list[PacketRecord]) -> dict[int, float]:
    """Seconds since the previous captured packet (0.0 for the first)."""
    deltas: dict[int, float] = {}
    previous: float | None = None
    for record in records:
        deltas[record.number] = 0.0 if previous is None else max(0.0, record.timestamp - previous)
        previous = record.timestamp
    return deltas


def delta_text(seconds: float) -> str:
    return f"{seconds:.6f}"


def _value(record: PacketRecord, key: str, processes: dict[int, ProcessInfo] | None) -> str:
    if key == "protocol":
        return record.protocol
    if key == "source":
        return record.source
    if key == "destination":
        return record.destination
    if key == "sport":
        return "" if record.source_port is None else str(record.source_port)
    if key == "dport":
        return "" if record.destination_port is None else str(record.destination_port)
    if key == "length":
        low = (record.length // LENGTH_BUCKET) * LENGTH_BUCKET
        return f"{low}-{low + LENGTH_BUCKET - 1}"
    if key == "process":
        info = (processes or {}).get(record.number)
        return info.name if info else ""
    raise ValueError(f"unknown distribution field {key!r}")


@dataclass(frozen=True, slots=True)
class DistributionRow:
    values: tuple[str, ...]
    count: int
    percent: float


def distribution(records: list[PacketRecord], fields: tuple[str, ...] | list[str],
                 display_filter: str = "", limit: int = 200,
                 processes: dict[int, ProcessInfo] | None = None) -> list[DistributionRow]:
    fields = tuple(fields)
    if not 1 <= len(fields) <= MAX_DISTRIBUTION_FIELDS:
        raise ValueError(f"choose from 1 to {MAX_DISTRIBUTION_FIELDS} fields")
    if len(set(fields)) != len(fields):
        raise ValueError("fields must be different")
    for field in fields:
        if field not in DISTRIBUTION_FIELDS:
            raise ValueError(f"unknown distribution field {field!r}")
    predicate = compile_filter(display_filter)
    counts: Counter[tuple[str, ...]] = Counter()
    for record in records:
        if predicate(record):
            counts[tuple(_value(record, field, processes) for field in fields)] += 1
    total = sum(counts.values())
    ordered = sorted(counts.items(), key=lambda item: (-item[1], item[0]))[:max(1, limit)]
    return [DistributionRow(values, count, 100.0 * count / total) for values, count in ordered]


def filter_for_row(fields: tuple[str, ...] | list[str], values: tuple[str, ...] | list[str]) -> str:
    """Build a display filter that selects packets matching one distribution row."""
    clauses: list[str] = []
    for field, value in zip(fields, values):
        if not value:
            continue
        if field == "protocol":
            clauses.append(f'protocol == "{value.casefold()}"')
        elif field in {"source", "destination"}:
            try:
                ipaddress.ip_address(value)
            except ValueError:
                continue
            clauses.append(f"ip.{'src' if field == 'source' else 'dst'} == {value}")
        elif field in {"sport", "dport"} and value.isdigit():
            side = "srcport" if field == "sport" else "dstport"
            clauses.append(f"(tcp.{side} == {value} || udp.{side} == {value})")
        elif field == "length":
            match = re.fullmatch(r"(\d+)-(\d+)", value)
            if match:
                clauses.append(f"(frame.len >= {match.group(1)} && frame.len <= {match.group(2)})")
    expression = " && ".join(clauses)
    compile_filter(expression)
    return expression


def io_series(records: list[PacketRecord], interval: float = 1.0, by: str = "packets",
              average: str = "none", window: int = 5, alpha: float = 0.3
              ) -> list[tuple[float, float, float | None]]:
    """Per-interval rate as (seconds from start, value per second, moving average or None)."""
    if by not in {"packets", "bytes"}:
        raise ValueError("by must be packets or bytes")
    if average not in {"none", "sma", "ewma"}:
        raise ValueError("average must be none, sma or ewma")
    if not interval or interval != interval or not 0.001 <= interval <= 3_600:
        raise ValueError("interval must be from 0.001 to 3600 seconds")
    if not 1 <= window <= 1_000:
        raise ValueError("window must be from 1 to 1000")
    if not 0 < alpha <= 1:
        raise ValueError("alpha must be greater than 0 and at most 1")
    if not records:
        return []
    start = min(record.timestamp for record in records)
    end = max(record.timestamp for record in records)
    bins = int((end - start) / interval) + 1
    if bins > MAX_IO_BINS:
        raise ValueError(f"interval is too small: more than {MAX_IO_BINS:,} points")
    totals = [0.0] * bins
    for record in records:
        index = min(bins - 1, int((record.timestamp - start) / interval))
        totals[index] += 1 if by == "packets" else record.length
    rates = [total / interval for total in totals]
    series: list[tuple[float, float, float | None]] = []
    smoothed: float | None = None
    for index, rate in enumerate(rates):
        average_value: float | None = None
        if average == "sma":
            recent = rates[max(0, index - window + 1):index + 1]
            average_value = sum(recent) / len(recent)
        elif average == "ewma":
            smoothed = rate if smoothed is None else alpha * rate + (1 - alpha) * smoothed
            average_value = smoothed
        series.append((index * interval, rate, average_value))
    return series


_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]")


def clean_tag(text: str) -> str:
    cleaned = " ".join(_CONTROL.sub(" ", text).split())[:MAX_TAG_LENGTH]
    if not cleaned:
        raise ValueError("a tag cannot be empty")
    return cleaned


def is_url_tag(tag: str) -> bool:
    return re.fullmatch(r"https?://[^\s]+", tag) is not None


class PacketTags:
    def __init__(self) -> None:
        self._tags: dict[int, str] = {}

    def set(self, number: int, text: str) -> str:
        tag = clean_tag(text)
        if number not in self._tags and len(self._tags) >= MAX_TAGS:
            raise ValueError(f"tag limit of {MAX_TAGS:,} reached")
        self._tags[number] = tag
        return tag

    def clear(self, number: int) -> None:
        self._tags.pop(number, None)

    def get(self, number: int) -> str:
        return self._tags.get(number, "")

    def as_dict(self) -> dict[int, str]:
        return dict(self._tags)

    def __len__(self) -> int:
        return len(self._tags)


def _safe(value: object) -> str:
    text = spreadsheet_safe_cell(value)
    return "'" + text if text[:1] in {"\t", "\r"} else text


def packets_csv(records: list[PacketRecord], processes: dict[int, ProcessInfo] | None = None,
                tags: dict[int, str] | None = None, bom: bool = False) -> bytes:
    """UTF-8 CSV of the packet list; cells that could run as spreadsheet formulas are neutralised."""
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer, lineterminator="\r\n")
    writer.writerow(["No.", "Time", "Delta", "Source", "Source port", "Destination", "Destination port",
                     "Protocol", "Length", "PID", "Process", "Tag", "Info"])
    deltas = delta_times(records)
    for record in records:
        info = (processes or {}).get(record.number)
        protocol, summary = display_protocol_info(record)
        writer.writerow([record.number, record.time_text, delta_text(deltas[record.number]),
                         _safe(record.source), record.source_port or "", _safe(record.destination),
                         record.destination_port or "", _safe(protocol), record.length,
                         info.pid if info else "", _safe(info.name if info else ""),
                         _safe((tags or {}).get(record.number, "")), _safe(summary)])
    data = buffer.getvalue().encode("utf-8")
    return (b"\xef\xbb\xbf" + data) if bom else data

"""Best-effort process attribution for packets from a live socket-table snapshot.

This is a point-in-time lookup of local sockets (PID and process name only). It is
meaningful for captures taken on this machine just now; it is not recorded in the
capture and is not available for captures made elsewhere.
"""

from __future__ import annotations

from dataclasses import dataclass

from .packet_tools import PacketRecord

_WILDCARDS = {"0.0.0.0", "::", ""}
MAX_SOCKETS = 100_000


@dataclass(frozen=True, slots=True)
class ProcessInfo:
    pid: int
    name: str


class ProcessMap:
    def __init__(self, sockets: dict[tuple[str, int], ProcessInfo] | None = None):
        # key: (address, port); address may be a wildcard
        self.sockets = dict(sockets or {})

    def lookup(self, record: PacketRecord) -> ProcessInfo | None:
        for address, port in ((record.source, record.source_port),
                              (record.destination, record.destination_port)):
            if port is None:
                continue
            found = self.sockets.get((address, port))
            if found is None:
                for wildcard in ("0.0.0.0", "::"):
                    found = self.sockets.get((wildcard, port))
                    if found is not None:
                        break
            if found is not None:
                return found
        return None

    def attribute(self, records: list[PacketRecord]) -> dict[int, ProcessInfo]:
        result: dict[int, ProcessInfo] = {}
        for record in records:
            info = self.lookup(record)
            if info is not None:
                result[record.number] = info
        return result


def snapshot_processes() -> ProcessMap:
    """Read the local socket table. Raises OSError when it cannot be read."""
    import psutil

    try:
        connections = psutil.net_connections(kind="inet")
    except (psutil.Error, OSError, PermissionError) as error:
        raise OSError(f"could not read the socket table: {error}") from error
    names: dict[int, str] = {}
    sockets: dict[tuple[str, int], ProcessInfo] = {}
    for connection in connections[:MAX_SOCKETS]:
        if not connection.pid or not connection.laddr:
            continue
        pid = connection.pid
        if pid not in names:
            try:
                names[pid] = psutil.Process(pid).name()[:64]
            except (psutil.Error, OSError):
                names[pid] = ""
        if not names[pid]:
            continue
        address, port = connection.laddr[0], connection.laddr[1]
        sockets[(address, port)] = ProcessInfo(pid, names[pid])
    return ProcessMap(sockets)

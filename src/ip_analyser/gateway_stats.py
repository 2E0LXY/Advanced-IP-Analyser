"""Read-only traffic statistics from a Clash/Mihomo gateway's external controller.

Only the documented ``GET /connections`` endpoint is called. The gateway must be on
loopback or a private network, nothing is written to it, and the API secret is never
stored or logged.
"""
from __future__ import annotations

import ipaddress
import json
import socket
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict
from dataclasses import dataclass, field

from .traffic_report import human_bytes

MAX_GATEWAY_RESPONSE_BYTES = 8 * 1024 * 1024
MAX_GATEWAY_CONNECTIONS = 20_000


@dataclass(slots=True)
class GatewayTotals:
    name: str
    upload: int = 0
    download: int = 0
    connections: int = 0
    detail: set[str] = field(default_factory=set)

    @property
    def bytes(self) -> int:
        return self.upload + self.download


@dataclass(slots=True)
class GatewaySnapshot:
    connections: int = 0
    upload: int = 0
    download: int = 0
    domains: list[GatewayTotals] = field(default_factory=list)
    proxies: list[GatewayTotals] = field(default_factory=list)
    rules: list[GatewayTotals] = field(default_factory=list)
    devices: list[GatewayTotals] = field(default_factory=list)
    addresses: list[GatewayTotals] = field(default_factory=list)


def validate_gateway_url(url: str) -> str:
    """Require an http(s) URL whose host is loopback or a private address."""
    parts = urllib.parse.urlsplit(url.strip())
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise ValueError("gateway URL must be http:// or https:// with a host")
    if parts.username or parts.password:
        raise ValueError("put the API secret in an environment variable, not in the URL")
    try:
        addresses = {ipaddress.ip_address(parts.hostname)}
    except ValueError:
        try:
            addresses = {ipaddress.ip_address(item[4][0].split("%")[0])
                         for item in socket.getaddrinfo(parts.hostname, parts.port or 80,
                                                        type=socket.SOCK_STREAM)}
        except (OSError, ValueError) as error:
            raise ValueError("gateway host could not be resolved") from error
    if not addresses or not all(item.is_private or item.is_loopback or item.is_link_local
                                for item in addresses):
        raise ValueError("gateway must be on loopback or a private network")
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, "", "", ""))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow a redirect: the secret must only go to the validated gateway."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def fetch_connections(url: str, secret: str = "", timeout: float = 5.0) -> list[dict]:
    base = validate_gateway_url(url)
    if secret and (not secret.isascii() or not secret.isprintable() or secret != secret.strip()):
        raise ValueError("the API secret contains characters that are not valid in an HTTP header "
                         "(check for a trailing newline)")
    request = urllib.request.Request(base + "/connections", headers={"Accept": "application/json"})
    if secret:
        request.add_header("Authorization", "Bearer " + secret)
    try:
        with urllib.request.build_opener(_NoRedirect).open(
                request, timeout=max(1.0, min(timeout, 30.0))) as response:
            body = response.read(MAX_GATEWAY_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as error:
        raise ValueError("gateway rejected the request"
                         + (" (check the API secret)" if error.code == 401 else f" (HTTP {error.code})")) from error
    except (urllib.error.URLError, OSError) as error:
        raise ValueError("gateway could not be reached") from error
    if len(body) > MAX_GATEWAY_RESPONSE_BYTES:
        raise ValueError("gateway response is too large")
    try:
        payload = json.loads(body)
    except ValueError as error:
        raise ValueError("gateway returned invalid data") from error
    connections = payload.get("connections") if isinstance(payload, dict) else None
    if not isinstance(connections, list):
        raise ValueError("gateway response has no connection list")
    return [item for item in connections[:MAX_GATEWAY_CONNECTIONS] if isinstance(item, dict)]


def _count(value) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


def summarise_connections(connections: list[dict], limit: int = 10) -> GatewaySnapshot:
    groups: dict[str, dict[str, GatewayTotals]] = {
        name: defaultdict(lambda: GatewayTotals("")) for name in
        ("domains", "proxies", "rules", "devices", "addresses")}
    snapshot = GatewaySnapshot()

    def add(kind: str, name: str, upload: int, download: int, detail: str = "") -> None:
        name = (name or "(unknown)")[:253]
        entry = groups[kind][name]
        entry.name = name
        entry.upload += upload
        entry.download += download
        entry.connections += 1
        if detail and len(entry.detail) < 20:
            entry.detail.add(detail[:253])

    for item in connections:
        metadata = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
        upload, download = _count(item.get("upload")), _count(item.get("download"))
        snapshot.connections += 1
        snapshot.upload += upload
        snapshot.download += download
        chains = [str(part) for part in item.get("chains", []) if isinstance(part, (str, int))] \
            if isinstance(item.get("chains"), list) else []
        host = str(metadata.get("host") or metadata.get("sniffHost") or "")
        destination = str(metadata.get("destinationIP") or "")
        source = str(metadata.get("sourceIP") or "")
        rule = str(item.get("rule") or "")
        payload = str(item.get("rulePayload") or "")
        add("domains", host or "(no host)", upload, download, destination)
        add("proxies", chains[0] if chains else "(none)", upload, download, host)
        add("rules", f"{rule} {payload}".strip(), upload, download, chains[0] if chains else "")
        add("devices", source, upload, download, host)
        if destination:
            add("addresses", destination, upload, download, host)
    limit = max(1, min(limit, 100))
    for kind in groups:
        ranked = sorted(groups[kind].values(), key=lambda item: item.bytes, reverse=True)[:limit]
        setattr(snapshot, kind, ranked)
    return snapshot


def gateway_report(snapshot: GatewaySnapshot) -> str:
    lines = [f"Gateway connections: {snapshot.connections}  "
             f"upload {human_bytes(snapshot.upload)}  download {human_bytes(snapshot.download)}"]
    for title, rows in (("Top domains", snapshot.domains), ("Proxy nodes", snapshot.proxies),
                        ("Routing rules", snapshot.rules), ("Devices", snapshot.devices),
                        ("Public addresses", snapshot.addresses)):
        lines.append(f"\n{title}")
        lines += [f"  {row.name}  {human_bytes(row.bytes)}  {row.connections} connections"
                  for row in rows] or ["  none"]
    return "\n".join(lines)

"""Remote server monitoring and management through the system OpenSSH client.

This module is free of Tk. It never handles passwords or passphrases: every
background connection uses ``BatchMode=yes`` (SSH key or agent login) and
``StrictHostKeyChecking=yes``. Text received from a server is treated as
untrusted data throughout.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import ntpath
import os
import posixpath
import queue
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .actions import validate_ssh_username

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
NOT_AVAILABLE = "Not available"
TRUNCATION_MARK = "\n[output truncated]"
MAX_OUTPUT_BYTES = 1_048_576
SNIPPET_OUTPUT_BYTES = 65_536
MAX_STORE_BYTES = 2 * 1024 * 1024
MONITOR_INTERVAL = 5.0
SNIPPET_PARALLELISM = 4
CONTAINER_ACTIONS = ("start", "stop", "restart", "pause", "unpause")

SSH_MISSING_MESSAGE = (
    "The OpenSSH client was not found. On Windows 10/11 add the optional feature "
    "'OpenSSH Client' (Settings > System > Optional features); on Debian install "
    "the openssh-client package.")

_HOSTNAME = re.compile(r"[A-Za-z0-9_](?:[A-Za-z0-9._-]{0,251}[A-Za-z0-9_])?\.?")
_ZONE = re.compile(r"[A-Za-z0-9_.-]+")
_CONTAINER_ID = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*")
_KEY_TYPE = re.compile(r"(?:ssh-(?:ed25519|rsa|dss)|ecdsa-sha2-nistp(?:256|384|521)|"
                       r"sk-(?:ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com)")


# --------------------------------------------------------------------------- validation

def _has_control(text: str) -> bool:
    return any(ord(char) < 32 or 127 <= ord(char) < 160 or char in "\u2028\u2029" for char in text)


def validate_host(host: str) -> str:
    """Accept an IP literal or a plain host name; never anything OpenSSH reads as an option."""
    host = host.strip()
    if not host or host.startswith("-") or len(host) > 253 or _has_control(host):
        raise ValueError("Host name or address is not valid")
    if ":" in host:
        address, _, zone = host.partition("%")
        ipaddress.IPv6Address(address)
        if "%" in host and not _ZONE.fullmatch(zone):
            raise ValueError("Host name or address is not valid")
        return host
    if not _HOSTNAME.fullmatch(host):
        raise ValueError("Host name or address is not valid")
    return host


def validate_port(port: int | str) -> int:
    value = int(port)
    if not 1 <= value <= 65_535:
        raise ValueError("Port must be between 1 and 65535")
    return value


def validate_user(username: str) -> str:
    username = username.strip()
    if not username:
        raise ValueError("Enter a username")
    return validate_ssh_username(username)


def validate_identity(path: str) -> str:
    path = path.strip()
    if path and (path.startswith("-") or _has_control(path) or "%" in path or "${" in path):
        raise ValueError("Identity file path contains unsupported characters")
    return path


def normalise_mac(mac: str) -> str:
    mac = mac.strip()
    if not mac:
        return ""
    compact = re.sub(r"[:-]", "", mac)
    if not re.fullmatch(r"[0-9A-Fa-f]{12}", compact):
        raise ValueError("MAC address must contain six octets")
    return ":".join(compact[index:index + 2] for index in range(0, 12, 2)).upper()


def validate_label(value: str, what: str, *, required: bool = True) -> str:
    value = value.strip()
    if required and not value:
        raise ValueError(f"Enter a {what}")
    if len(value) > 80 or _has_control(value):
        raise ValueError(f"The {what} is too long or contains control characters")
    return value


def validate_container_id(value: str) -> str:
    if not _CONTAINER_ID.fullmatch(value) or len(value) > 255:
        raise ValueError("Container ID contains unsupported characters")
    return value


def validate_command(command: str) -> str:
    command = command.replace("\r\n", "\n").strip()
    if not command:
        raise ValueError("Enter a command")
    if len(command) > 4000:
        raise ValueError("Commands are limited to 4000 characters")
    if command.startswith("-") or any(ord(char) < 32 and char not in "\n\t" for char in command):
        raise ValueError("The command starts with '-' or contains control characters")
    return command


# --------------------------------------------------------------------------- persistence

@dataclass(frozen=True)
class ServerProfile:
    name: str
    host: str
    username: str
    port: int = 22
    identity_file: str = ""
    group: str = ""
    mac: str = ""

    def __post_init__(self):
        for key, value in (("name", validate_label(self.name, "name")),
                           ("host", validate_host(self.host)),
                           ("username", validate_user(self.username)),
                           ("port", validate_port(self.port)),
                           ("identity_file", validate_identity(self.identity_file)),
                           ("group", validate_label(self.group, "group", required=False)),
                           ("mac", normalise_mac(self.mac))):
            object.__setattr__(self, key, value)

    @property
    def target(self) -> str:
        return f"{self.username}@{self.host}" + (f":{self.port}" if self.port != 22 else "")


@dataclass(frozen=True)
class Snippet:
    name: str
    command: str
    group: str = ""

    def __post_init__(self):
        object.__setattr__(self, "name", validate_label(self.name, "name"))
        object.__setattr__(self, "command", validate_command(self.command))
        object.__setattr__(self, "group", validate_label(self.group, "group", required=False))


def default_store_path() -> Path:
    return Path.home() / ".config" / "advanced-ip-analyser" / "servers.json"


class ServerStore:
    """Profiles and snippets in one JSON file, written atomically (0600 on POSIX)."""

    def __init__(self, path: Path | None = None):
        self.path = path or default_store_path()
        self.servers: list[ServerProfile] = []
        self.snippets: list[Snippet] = []

    def load(self) -> "ServerStore":
        if not self.path.exists():
            self.servers, self.snippets = [], []
            return self
        if self.path.stat().st_size > MAX_STORE_BYTES:
            raise ValueError("servers file is too large")
        data = json.loads(self.path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or data.get("format") != 1:
            raise ValueError("unsupported servers file")
        try:
            servers = [ServerProfile(**item) for item in data.get("servers", [])]
            snippets = [Snippet(**item) for item in data.get("snippets", [])]
        except (TypeError, AttributeError) as error:
            raise ValueError("servers file contains an invalid entry") from error
        self.servers, self.snippets = servers, snippets
        return self

    def save(self) -> None:
        content = json.dumps({"format": 1, "servers": [asdict(item) for item in self.servers],
                              "snippets": [asdict(item) for item in self.snippets]}, indent=2) + "\n"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        descriptor, temporary = tempfile.mkstemp(prefix=".servers.", dir=self.path.parent)
        try:
            if os.name != "nt":
                os.chmod(temporary, 0o600)
            with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.path)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)

    def find(self, name: str) -> ServerProfile | None:
        return next((item for item in self.servers if item.name == name), None)

    def put_server(self, profile: ServerProfile, replacing: str | None = None) -> None:
        if profile.name != replacing and self.find(profile.name):
            raise ValueError(f"A server named {profile.name!r} already exists")
        previous = self.servers
        self.servers = [item for item in self.servers if item.name not in (replacing, profile.name)]
        self.servers.append(profile)
        self.servers.sort(key=lambda item: (item.group.casefold(), item.name.casefold()))
        self._save_or_restore("servers", previous)

    def delete_server(self, name: str) -> None:
        previous = self.servers
        self.servers = [item for item in self.servers if item.name != name]
        self._save_or_restore("servers", previous)

    def put_snippet(self, snippet: Snippet, replacing: str | None = None) -> None:
        if snippet.name != replacing and any(item.name == snippet.name for item in self.snippets):
            raise ValueError(f"A snippet named {snippet.name!r} already exists")
        previous = self.snippets
        self.snippets = [item for item in self.snippets if item.name not in (replacing, snippet.name)]
        self.snippets.append(snippet)
        self.snippets.sort(key=lambda item: (item.group.casefold(), item.name.casefold()))
        self._save_or_restore("snippets", previous)

    def delete_snippet(self, name: str) -> None:
        previous = self.snippets
        self.snippets = [item for item in self.snippets if item.name != name]
        self._save_or_restore("snippets", previous)

    def _save_or_restore(self, attribute: str, previous: list) -> None:
        try:
            self.save()
        except OSError:
            setattr(self, attribute, previous)
            raise


# --------------------------------------------------------------------------- process runner

@dataclass
class CommandResult:
    returncode: int
    stdout: str = ""
    stderr: str = ""
    truncated: bool = False
    timed_out: bool = False


class Runner:
    """Run argv lists with bounded output and timeouts, and kill children on close."""

    def __init__(self):
        self._processes: set[subprocess.Popen] = set()
        self._lock = threading.Lock()
        self.closed = False

    def _spawn(self, argv: Sequence[str], *, stdin, cwd=None) -> subprocess.Popen:
        environment = dict(os.environ)
        if os.name != "nt":
            # Lets sftp print non-ASCII names instead of octal escapes.
            environment.pop("LC_ALL", None)
            environment["LC_CTYPE"] = "C.UTF-8"
        with self._lock:
            if self.closed:
                raise OSError("the Servers page is closing")
            process = subprocess.Popen(
                list(argv), stdin=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                cwd=cwd, env=environment,
                creationflags=CREATE_NO_WINDOW if os.name == "nt" else 0)
            self._processes.add(process)
        return process

    def _finish(self, process: subprocess.Popen) -> None:
        if process.poll() is None:
            process.kill()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
        with self._lock:
            self._processes.discard(process)

    def run(self, argv: Sequence[str], *, input_text: str | None = None, timeout: float = 30,
            limit: int = MAX_OUTPUT_BYTES, cwd: str | None = None) -> CommandResult:
        process = self._spawn(argv, stdin=subprocess.PIPE if input_text is not None else
                              subprocess.DEVNULL, cwd=cwd)
        buffers = {"out": bytearray(), "err": bytearray()}
        cut = {"out": False, "err": False}

        def drain(stream, key):
            try:
                while chunk := stream.read1(65_536):
                    room = limit - len(buffers[key])
                    buffers[key].extend(chunk[:max(0, room)])
                    cut[key] = cut[key] or len(chunk) > room
            except (OSError, ValueError):
                pass

        def feed():
            try:
                process.stdin.write(input_text.encode("utf-8"))
                process.stdin.close()
            except (OSError, ValueError):
                pass

        readers = [threading.Thread(target=drain, args=(process.stdout, "out"), daemon=True),
                   threading.Thread(target=drain, args=(process.stderr, "err"), daemon=True)]
        for thread in readers:
            thread.start()
        if input_text is not None:
            threading.Thread(target=feed, daemon=True).start()
        timed_out = False
        try:
            process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
        finally:
            self._finish(process)
        # A background SSH master may keep a pipe open, so the wait is bounded.
        for thread in readers:
            thread.join(timeout=2)
        out = bytes(buffers["out"]).decode("utf-8", errors="replace")
        err = bytes(buffers["err"]).decode("utf-8", errors="replace")
        if cut["out"]:
            out += TRUNCATION_MARK
        if cut["err"]:
            err += TRUNCATION_MARK
        return CommandResult(process.returncode if process.returncode is not None else -1,
                             out, err, cut["out"] or cut["err"], timed_out)

    def stream(self, argv: Sequence[str], *, input_text: str, stop: threading.Event,
               timeout: float) -> Iterator[str]:
        """Yield output lines of a long-running command until it ends, stalls or is stopped.

        The final item is raised as ``RemoteError`` when the command ends by itself.
        """
        process = self._spawn(argv, stdin=subprocess.PIPE)
        lines: queue.Queue[str | None] = queue.Queue(maxsize=10_000)
        errors = bytearray()

        def read_out():
            try:
                while not stop.is_set():
                    line = process.stdout.readline(65_536)
                    if not line:
                        break
                    lines.put(line.decode("utf-8", errors="replace"), timeout=timeout)
            except (OSError, ValueError, queue.Full):
                pass
            try:
                lines.put(None, timeout=timeout)
            except queue.Full:
                pass

        def read_err():
            try:
                while chunk := process.stderr.read1(4096):
                    errors.extend(chunk[:max(0, 8192 - len(errors))])
            except (OSError, ValueError):
                pass

        error_thread = threading.Thread(target=read_err, daemon=True)
        error_thread.start()
        threading.Thread(target=read_out, daemon=True).start()
        try:
            try:
                process.stdin.write(input_text.encode("utf-8"))
                process.stdin.close()
            except OSError:
                pass
            last = time.monotonic()
            while not stop.is_set() and not self.closed:
                try:
                    line = lines.get(timeout=0.2)
                except queue.Empty:
                    if time.monotonic() - last > timeout:
                        raise RemoteError("timeout", "The server stopped sending samples")
                    continue
                if line is None:
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        pass
                    error_thread.join(timeout=2)
                    raise classify_failure(CommandResult(
                        process.returncode if process.returncode is not None else -1,
                        stderr=errors.decode("utf-8", errors="replace")))
                last = time.monotonic()
                yield line
        finally:
            self._finish(process)

    def close(self) -> None:
        with self._lock:
            self.closed = True
            processes = list(self._processes)
        for process in processes:
            try:
                process.kill()
            except OSError:
                pass


class RemoteError(RuntimeError):
    def __init__(self, kind: str, message: str):
        super().__init__(message)
        self.kind = kind


def classify_failure(result: CommandResult) -> RemoteError:
    text = result.stderr
    if "REMOTE HOST IDENTIFICATION HAS CHANGED" in text or "POSSIBLE DNS SPOOFING" in text:
        return RemoteError("host_changed", "WARNING: the server's host key has CHANGED. The connection "
                           "was refused. This can mean interception or a reinstalled server; check with "
                           "the server's administrator. known_hosts was not modified.")
    if "Host key verification failed" in text or "host key is known for" in text:
        return RemoteError("host_unknown", "The server's host key is not trusted yet. "
                           "Use 'Verify host key' first.")
    if "Permission denied (" in text:
        return RemoteError("auth", "Login failed. Check the username and that your SSH key or agent is "
                           "accepted (passwords are not supported).")
    if result.timed_out:
        return RemoteError("timeout", "The command timed out")
    detail = next((line.strip() for line in reversed(text.splitlines()) if line.strip()), "")
    detail = "".join(char for char in detail if not _has_control(char))[:300]
    return RemoteError("failed", detail or f"SSH exited with status {result.returncode}")


# --------------------------------------------------------------------------- host keys

@dataclass(frozen=True)
class HostKey:
    key_type: str
    blob: str

    @property
    def fingerprint(self) -> str:
        digest = hashlib.sha256(base64.b64decode(self.blob)).digest()
        return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


@dataclass(frozen=True)
class HostKeyReport:
    status: str  # "new", "trusted", "changed" or "unverifiable"
    token: str
    known_hosts: Path
    keys: tuple[HostKey, ...] = ()
    message: str = ""


def parse_key_lines(text: str) -> list[tuple[str, HostKey]]:
    """Parse ``[@marker] host type base64`` lines from ssh-keyscan or ssh-keygen -F."""
    found = []
    for line in text.splitlines():
        parts = line.split()
        if not parts or parts[0].startswith("#"):
            continue
        marker = parts.pop(0) if parts[0].startswith("@") else ""
        if len(parts) < 3 or not _KEY_TYPE.fullmatch(parts[1]):
            continue
        try:
            raw = base64.b64decode(parts[2], validate=True)
        except ValueError:
            continue
        if raw:
            found.append((marker, HostKey(parts[1], parts[2])))
    return found


def compare_host_keys(known: list[tuple[str, HostKey]], scanned: list[HostKey]) -> str:
    """Fail closed: anything other than "no entry" or an exact match is not offered for adding."""
    if not known:
        return "new"
    if any(marker == "@revoked" for marker, _ in known):
        return "unverifiable"
    plain = [key for marker, key in known if not marker]
    if not plain:
        return "unverifiable"
    matched = False
    for key in scanned:
        same_type = [item for item in plain if item.key_type == key.key_type]
        if same_type:
            if key not in same_type:
                return "changed"
            matched = True
    return "trusted" if matched else "changed"


# --------------------------------------------------------------------------- remote scripts

def _sh(body: str) -> str:
    # The whole script is parsed before it runs, so nothing can consume it through stdin.
    return "main() {\nLC_ALL=C; export LC_ALL\n" + body + "\n}\nmain </dev/null\nexit $?\n"


_LINUX_SAMPLE = r"""
echo @@begin
echo @@uptime; cat /proc/uptime
echo @@loadavg; cat /proc/loadavg
echo @@stat; grep '^cpu' /proc/stat
echo @@meminfo; cat /proc/meminfo
echo @@df; df -P -k 2>/dev/null
echo @@mountinfo; cat /proc/self/mountinfo
echo @@diskstats; cat /proc/diskstats
echo @@netdev; cat /proc/net/dev
echo @@tcp; cat /proc/net/tcp /proc/net/tcp6 2>/dev/null | awk '$1!="sl"{c[$4]++} END{for(k in c) print k, c[k]}'
if ps -eo pid,user,pcpu,pmem,comm >/dev/null 2>&1; then
echo @@ps; ps -eo pid,user,pcpu,pmem,comm --sort=-pcpu 2>/dev/null | head -n 11
else
echo @@top; top -bn1 2>/dev/null | head -n 20
fi
echo @@end
"""

_DARWIN_SAMPLE = r"""
echo @@begin
echo @@now; date +%s
echo @@boottime; sysctl -n kern.boottime
echo @@loadavg; sysctl -n vm.loadavg
echo @@topcpu; top -l 2 -n 0 -s 1 2>/dev/null | grep '^CPU usage'
echo @@memsize; sysctl -n hw.memsize
echo @@vmstat; vm_stat
echo @@swapusage; sysctl -n vm.swapusage
echo @@df; df -P -k 2>/dev/null
echo @@netstat; netstat -ibn
echo @@tcp; netstat -an -p tcp | awk '/^tcp/{c[$NF]++} END{for(k in c) print k, c[k]}'
echo @@ps; ps -Ao pid,user,pcpu,pmem,comm -r | head -n 11
echo @@end
"""

_FREEBSD_SAMPLE = r"""
echo @@begin
echo @@now; date +%s
echo @@boottime; sysctl -n kern.boottime
echo @@loadavg; sysctl -n vm.loadavg
echo @@cptime; sysctl -n kern.cp_time
echo @@cptimes; sysctl -n kern.cp_times
echo @@vm; sysctl hw.physmem hw.pagesize vm.stats.vm.v_free_count vm.stats.vm.v_inactive_count
echo @@swapinfo; swapinfo -k 2>/dev/null
echo @@df; df -P -k 2>/dev/null
echo @@netstat; netstat -ibn
echo @@tcp; netstat -an -p tcp | awk '/^tcp/{c[$NF]++} END{for(k in c) print k, c[k]}'
echo @@ps; ps -axo pid,user,pcpu,pmem,comm -r | head -n 11
echo @@end
"""

_WINDOWS_SAMPLE = (
    "$ErrorActionPreference='SilentlyContinue';$r=@{};"
    "$o=gcim Win32_OperatingSystem;if($o){$r.up=($o.LocalDateTime-$o.LastBootUpTime).TotalSeconds;"
    "$r.memtotal=$o.TotalVisibleMemorySize;$r.memfree=$o.FreePhysicalMemory};"
    "$p=@(gcim Win32_PageFileUsage);if($p){$r.swaptotal=($p|measure AllocatedBaseSize -sum).Sum;"
    "$r.swapused=($p|measure CurrentUsage -sum).Sum};"
    "$r.cpu=@(gcim Win32_PerfFormattedData_PerfOS_Processor|select Name,PercentProcessorTime);"
    "$r.disks=@(gcim Win32_LogicalDisk -Filter 'DriveType=3'|select DeviceID,Size,FreeSpace);"
    "$r.io=@(gcim Win32_PerfFormattedData_PerfDisk_LogicalDisk|select Name,DiskReadBytesPersec,DiskWriteBytesPersec);"
    "$r.net=@(Get-NetAdapterStatistics|select Name,ReceivedBytes,SentBytes);"
    "$t=@{};Get-NetTCPConnection|%{$t[[string]$_.State]++};$r.tcp=$t;"
    "$r.ps=@(gcim Win32_PerfFormattedData_PerfProc_Process|?{$_.Name -ne '_Total' -and $_.Name -ne 'Idle'}|"
    "sort PercentProcessorTime -desc|select -first 10 IDProcess,Name,PercentProcessorTime,WorkingSetPrivate);"
    "'@@begin';'@@json';ConvertTo-Json $r -Depth 4 -Compress;'@@end'")

_UNIX_SAMPLES = {"linux": _LINUX_SAMPLE, "darwin": _DARWIN_SAMPLE, "freebsd": _FREEBSD_SAMPLE}
OS_NAMES = {"linux": "Linux", "darwin": "macOS", "freebsd": "FreeBSD", "windows": "Windows"}


def powershell_command(script: str) -> str:
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    return f"powershell -NoProfile -NonInteractive -EncodedCommand {encoded}"


def sample_invocation(os_kind: str) -> tuple[str, str | None]:
    """Return the (remote command, stdin) for one constant, read-only sample."""
    if os_kind == "windows":
        return powershell_command(_WINDOWS_SAMPLE), None
    return "sh -s", _sh(_UNIX_SAMPLES[os_kind])


def stream_invocation(os_kind: str, interval: int) -> tuple[str, str]:
    """A long-running loop emitting one delimited sample every ``interval`` seconds."""
    interval = max(2, min(int(interval), 3600))
    if os_kind == "windows":
        script = f"while($true){{{_WINDOWS_SAMPLE};[Console]::Out.Flush();Start-Sleep {interval}}}"
        return powershell_command(script), ""
    return "sh -s", _sh(f"while :; do\n{_UNIX_SAMPLES[os_kind]}\nsleep {interval} || return 1\ndone")


# --------------------------------------------------------------------------- parsing

@dataclass
class Disk:
    mount: str
    used: int | None
    total: int | None
    device: str = ""
    io_key: str = ""
    read_rate: float | None = None
    write_rate: float | None = None


@dataclass
class Interface:
    name: str
    rx_total: int | None
    tx_total: int | None
    rx_rate: float | None = None
    tx_rate: float | None = None


@dataclass
class Process:
    pid: int
    user: str | None
    cpu: float | None
    memory: float | None
    name: str
    rss: int | None = None


@dataclass
class Sample:
    """One observation. ``None`` means the server did not provide the value."""

    os_kind: str
    uptime: float | None = None
    clock: float | None = None
    load: tuple[float, float, float] | None = None
    cpu_percent: float | None = None
    core_percent: list[float | None] = field(default_factory=list)
    cpu_ticks: dict[str, tuple[int, int]] = field(default_factory=dict)  # name: (busy, total)
    mem_used: int | None = None
    mem_total: int | None = None
    swap_used: int | None = None
    swap_total: int | None = None
    disks: list[Disk] = field(default_factory=list)
    io_counters: dict[str, tuple[int, int]] = field(default_factory=dict)  # bytes read, written
    interfaces: list[Interface] = field(default_factory=list)
    tcp: dict[str, int] | None = None
    processes: list[Process] | None = None


def split_sections(text: str) -> dict[str, list[str]]:
    sections: dict[str, list[str]] = {}
    current = None
    for line in text.splitlines():
        line = line.rstrip("\r")
        if line.startswith("@@"):
            current = line[2:].strip()
            sections.setdefault(current, [])
        elif current is not None:
            sections[current].append(line)
    return sections


def _number(value, kind=float):
    try:
        result = kind(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return result if result == result and result not in (float("inf"), float("-inf")) else None


def _first(sections, name) -> str:
    return next((line.strip() for line in sections.get(name, []) if line.strip()), "")


def parse_df(lines: list[str]) -> list[Disk]:
    disks, seen = [], set()
    pattern = re.compile(r"^(.*?)\s+(\d+)\s+(\d+)\s+(-?\d+)\s+(?:\d+%|-)\s+(/.*)$")
    for line in lines:
        match = pattern.match(line)
        if not match:
            continue
        device, total, used, _available, mount = match.groups()
        if int(total) == 0 or device in {"devtmpfs", "devfs", "udev", "shm"} or mount in seen:
            continue
        seen.add(mount)
        disks.append(Disk(mount=mount, used=int(used) * 1024, total=int(total) * 1024, device=device))
    return disks


_TCP_HEX = {"01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1",
            "05": "FIN_WAIT2", "06": "TIME_WAIT", "07": "CLOSE", "08": "CLOSE_WAIT",
            "09": "LAST_ACK", "0A": "LISTEN", "0B": "CLOSING"}


def parse_tcp(lines: list[str] | None) -> dict[str, int] | None:
    if lines is None:
        return None
    states: dict[str, int] = {}
    for line in lines:
        parts = line.split()
        if len(parts) == 2 and parts[1].isdigit():
            name = _TCP_HEX.get(parts[0].upper(), parts[0].upper())
            states[name] = states.get(name, 0) + int(parts[1])
    return states or None


def parse_ps(lines: list[str]) -> list[Process] | None:
    processes = []
    for line in lines:
        parts = line.split(None, 4)
        if len(parts) == 5 and parts[0].isdigit():
            processes.append(Process(int(parts[0]), parts[1], _number(parts[2]),
                                     _number(parts[3]), parts[4].strip()))
    return processes[:10] or None


def parse_top(lines: list[str]) -> list[Process] | None:
    """BusyBox ``top -bn1``, used where ``ps`` cannot report CPU."""
    header: list[str] = []
    processes = []
    for line in lines:
        parts = line.split()
        if "PID" in parts and "COMMAND" in parts:
            header = parts
            continue
        if not header or len(parts) < len(header) or not parts[0].isdigit():
            continue
        # The state column can split into two words (for example "S <"); align from both ends.
        values = line.split()
        if len(values) > 3 and values[4:5] in (["<"], ["N"]):
            del values[4]
        row = dict(zip(header[:-1], values))
        cpu = _number(row.get("%CPU", "").rstrip("%"))
        processes.append(Process(int(parts[0]), row.get("USER"), cpu, None,
                                 " ".join(values[len(header) - 1:])[:120]))
    processes.sort(key=lambda item: item.cpu if item.cpu is not None else -1, reverse=True)
    return processes[:10] or None


def parse_linux(text: str) -> Sample:
    sections = split_sections(text)
    sample = Sample("linux")
    uptime = _first(sections, "uptime").split()
    sample.uptime = sample.clock = _number(uptime[0]) if uptime else None
    load = [_number(item) for item in _first(sections, "loadavg").split()[:3]]
    if len(load) == 3 and None not in load:
        sample.load = tuple(load)
    for line in sections.get("stat", []):
        parts = line.split()
        if len(parts) >= 5 and re.fullmatch(r"cpu\d*", parts[0]):
            ticks = [_number(item, int) for item in parts[1:9]]
            if None not in ticks:
                idle = ticks[3] + (ticks[4] if len(ticks) > 4 else 0)
                sample.cpu_ticks[parts[0]] = (sum(ticks) - idle, sum(ticks))
    memory = {}
    for line in sections.get("meminfo", []):
        key, _, value = line.partition(":")
        fields = value.split()
        if fields and fields[0].isdigit():
            memory[key] = int(fields[0]) * 1024
    sample.mem_total = memory.get("MemTotal")
    available = memory.get("MemAvailable")
    if available is None and all(key in memory for key in ("MemFree", "Buffers", "Cached")):
        available = memory["MemFree"] + memory["Buffers"] + memory["Cached"]
    if sample.mem_total is not None and available is not None:
        sample.mem_used = max(0, sample.mem_total - available)
    sample.swap_total = memory.get("SwapTotal")
    if sample.swap_total is not None and "SwapFree" in memory:
        sample.swap_used = max(0, sample.swap_total - memory["SwapFree"])

    numbers = {}
    for line in sections.get("diskstats", []):
        parts = line.split()
        if len(parts) >= 10 and parts[5].isdigit() and parts[9].isdigit():
            numbers[f"{parts[0]}:{parts[1]}"] = parts[2]
            sample.io_counters[parts[2]] = (int(parts[5]) * 512, int(parts[9]) * 512)
    mounts = {}
    for line in sections.get("mountinfo", []):
        parts = line.split()
        if len(parts) >= 5:
            point = re.sub(r"\\([0-7]{3})", lambda match: chr(int(match[1], 8)), parts[4])
            mounts[point] = parts[2]
    sample.disks = parse_df(sections.get("df", []))
    for disk in sample.disks:
        key = numbers.get(mounts.get(disk.mount, ""), "")
        if not key and disk.device.startswith("/dev/"):
            key = posixpath.basename(disk.device)
        disk.io_key = key if key in sample.io_counters else ""
    for line in sections.get("netdev", []):
        name, separator, values = line.partition(":")
        fields = values.split()
        if separator and len(fields) >= 16 and fields[0].isdigit() and fields[8].isdigit():
            sample.interfaces.append(Interface(name.strip(), int(fields[0]), int(fields[8])))
    sample.tcp = parse_tcp(sections.get("tcp"))
    if "ps" in sections:
        sample.processes = parse_ps(sections["ps"])
    elif "top" in sections:
        sample.processes = parse_top(sections["top"])
    return sample


def _parse_netstat(lines: list[str]) -> list[Interface]:
    interfaces = []
    for line in lines:
        parts = line.split()
        if len(parts) < 9 or not parts[2].startswith("<Link"):
            continue
        # Columns are counted from the end because the link address can be empty.
        if parts[-1].isdigit() and parts[-2].isdigit() and parts[-5].isdigit():
            name = parts[0].rstrip("*")
            interfaces.append(Interface(name, int(parts[-5]), int(parts[-2])))
    return interfaces


def _parse_bsd_common(sections, sample: Sample) -> None:
    now = _number(_first(sections, "now"))
    boot = re.search(r"\bsec\s*=\s*(\d+)", _first(sections, "boottime"))
    sample.clock = now
    if now is not None and boot:
        sample.uptime = max(0.0, now - int(boot[1]))
    load = [_number(item) for item in _first(sections, "loadavg").strip("{} ").split()[:3]]
    if len(load) == 3 and None not in load:
        sample.load = tuple(load)
    sample.disks = parse_df(sections.get("df", []))
    sample.interfaces = _parse_netstat(sections.get("netstat", []))
    sample.tcp = parse_tcp(sections.get("tcp"))
    sample.processes = parse_ps(sections.get("ps", []))


def _size_suffix(text: str) -> int | None:
    match = re.fullmatch(r"([\d.]+)([KMGT])", text)
    value = _number(match[1]) if match else None
    return None if value is None else int(value * 1024 ** ("KMGT".index(match[2]) + 1))


def parse_darwin(text: str) -> Sample:
    sections = split_sections(text)
    sample = Sample("darwin")
    _parse_bsd_common(sections, sample)
    usage = [line for line in sections.get("topcpu", []) if "idle" in line]
    if usage:
        idle = re.search(r"([\d.]+)%\s+idle", usage[-1])
        if idle and _number(idle[1]) is not None:
            sample.cpu_percent = max(0.0, min(100.0, 100 - float(idle[1])))
    sample.mem_total = _number(_first(sections, "memsize"), int)
    vm = "\n".join(sections.get("vmstat", []))
    page = re.search(r"page size of (\d+) bytes", vm)
    pages = {key: int(value) for key, value in re.findall(r"^Pages ([\w -]+):\s+(\d+)\.", vm, re.M)}
    if page and sample.mem_total and "free" in pages and "inactive" in pages:
        available = (pages["free"] + pages["inactive"] + pages.get("speculative", 0)) * int(page[1])
        sample.mem_used = max(0, sample.mem_total - available)
    swap = dict(re.findall(r"(total|used)\s*=\s*([\d.]+[KMGT])", _first(sections, "swapusage")))
    sample.swap_total = _size_suffix(swap.get("total", ""))
    sample.swap_used = _size_suffix(swap.get("used", ""))
    return sample


def parse_freebsd(text: str) -> Sample:
    sections = split_sections(text)
    sample = Sample("freebsd")
    _parse_bsd_common(sections, sample)

    def ticks(values):  # user nice system interrupt idle
        return (sum(values) - values[4], sum(values))

    total = _first(sections, "cptime").split()
    if len(total) == 5 and all(item.isdigit() for item in total):
        sample.cpu_ticks["cpu"] = ticks([int(item) for item in total])
    cores = _first(sections, "cptimes").split()
    if cores and len(cores) % 5 == 0 and all(item.isdigit() for item in cores):
        for index in range(len(cores) // 5):
            sample.cpu_ticks[f"cpu{index}"] = ticks([int(item) for item in cores[index * 5:index * 5 + 5]])
    values = {}
    for line in sections.get("vm", []):
        key, _, value = line.partition(":")
        if value.strip().isdigit():
            values[key.strip()] = int(value.strip())
    sample.mem_total = values.get("hw.physmem")
    needed = ("hw.pagesize", "vm.stats.vm.v_free_count", "vm.stats.vm.v_inactive_count")
    if sample.mem_total is not None and all(key in values for key in needed):
        available = (values[needed[1]] + values[needed[2]]) * values[needed[0]]
        sample.mem_used = max(0, sample.mem_total - available)
    rows = [line.split() for line in sections.get("swapinfo", [])]
    rows = [row for row in rows if len(row) >= 3 and row[0].startswith("/") and
            row[1].isdigit() and row[2].isdigit()]
    if rows:
        sample.swap_total = sum(int(row[1]) for row in rows) * 1024
        sample.swap_used = sum(int(row[2]) for row in rows) * 1024
    return sample


def _rows(value) -> list[dict]:
    if isinstance(value, dict):
        value = [value]
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def parse_windows(text: str) -> Sample:
    sections = split_sections(text)
    sample = Sample("windows")
    try:
        data = json.loads(_first(sections, "json"))
    except ValueError:
        return sample
    if not isinstance(data, dict):
        return sample
    sample.uptime = sample.clock = _number(data.get("up"))

    def scaled(key, factor):
        value = _number(data.get(key))
        return None if value is None else int(value * factor)

    sample.mem_total = scaled("memtotal", 1024)
    free = scaled("memfree", 1024)
    if sample.mem_total is not None and free is not None:
        sample.mem_used = max(0, sample.mem_total - free)
    sample.swap_total = scaled("swaptotal", 1024 * 1024)
    sample.swap_used = scaled("swapused", 1024 * 1024)
    cores = {}
    for row in _rows(data.get("cpu")):
        value = _number(row.get("PercentProcessorTime"))
        name = str(row.get("Name"))
        if name == "_Total":
            sample.cpu_percent = value
        elif name.isdigit():
            cores[int(name)] = value
    sample.core_percent = [cores[key] for key in sorted(cores)]
    io = {str(row.get("Name")): row for row in _rows(data.get("io"))}
    for row in _rows(data.get("disks")):
        total, available = _number(row.get("Size"), int), _number(row.get("FreeSpace"), int)
        name = str(row.get("DeviceID") or "")
        if not name:
            continue
        rates = io.get(name, {})
        sample.disks.append(Disk(
            name, None if total is None or available is None else total - available, total,
            read_rate=_number(rates.get("DiskReadBytesPersec")),
            write_rate=_number(rates.get("DiskWriteBytesPersec"))))
    for row in _rows(data.get("net")):
        if row.get("Name"):
            sample.interfaces.append(Interface(str(row["Name"]), _number(row.get("ReceivedBytes"), int),
                                               _number(row.get("SentBytes"), int)))
    states = data.get("tcp")
    if isinstance(states, dict):
        sample.tcp = {str(key).upper(): int(value) for key, value in states.items()
                      if isinstance(value, int)} or None
    processes = []
    for row in _rows(data.get("ps")):
        pid = _number(row.get("IDProcess"), int)
        if pid is not None:
            processes.append(Process(pid, None, _number(row.get("PercentProcessorTime")), None,
                                     str(row.get("Name", "")),
                                     _number(row.get("WorkingSetPrivate"), int)))
    sample.processes = processes or None
    return sample


PARSERS = {"linux": parse_linux, "darwin": parse_darwin, "freebsd": parse_freebsd,
           "windows": parse_windows}


def rate(previous: int | None, current: int | None, seconds: float | None) -> float | None:
    """Per-second rate of a counter, or None on a first sample or counter reset."""
    if previous is None or current is None or seconds is None or seconds <= 0 or current < previous:
        return None
    return (current - previous) / seconds


def apply_rates(previous: Sample | None, current: Sample, elapsed: float | None = None) -> Sample:
    """Fill CPU percentages and throughput in ``current`` from two observations."""
    if previous is None or previous.os_kind != current.os_kind:
        return current
    if previous.uptime is not None and current.uptime is not None and current.uptime < previous.uptime:
        return current  # rebooted: every counter restarted
    if previous.clock is not None and current.clock is not None and current.clock > previous.clock:
        elapsed = current.clock - previous.clock
    percentages = {}
    for name, (busy, total) in current.cpu_ticks.items():
        if name in previous.cpu_ticks:
            busy_delta = busy - previous.cpu_ticks[name][0]
            total_delta = total - previous.cpu_ticks[name][1]
            if total_delta > 0 and 0 <= busy_delta <= total_delta:
                percentages[name] = 100 * busy_delta / total_delta
    if current.cpu_ticks:
        current.cpu_percent = percentages.get("cpu")
        cores = sorted((name for name in current.cpu_ticks if name != "cpu"), key=lambda n: int(n[3:]))
        current.core_percent = [percentages.get(name) for name in cores]
    for disk in current.disks:
        before, after = previous.io_counters.get(disk.io_key), current.io_counters.get(disk.io_key)
        if disk.io_key and before and after:
            disk.read_rate = rate(before[0], after[0], elapsed)
            disk.write_rate = rate(before[1], after[1], elapsed)
    earlier = {item.name: item for item in previous.interfaces}
    for item in current.interfaces:
        if item.name in earlier:
            item.rx_rate = rate(earlier[item.name].rx_total, item.rx_total, elapsed)
            item.tx_rate = rate(earlier[item.name].tx_total, item.tx_total, elapsed)
    return current


def format_bytes(value: float | None) -> str:
    if value is None:
        return NOT_AVAILABLE
    amount = float(value)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if amount < 1024:
            return f"{amount:.0f} {unit}" if unit == "B" else f"{amount:.1f} {unit}"
        amount /= 1024
    return f"{amount:.1f} PB"


def format_rate(value: float | None) -> str:
    return NOT_AVAILABLE if value is None else f"{format_bytes(value)}/s"


def format_percent(value: float | None) -> str:
    return NOT_AVAILABLE if value is None else f"{value:.1f}%"


def format_usage(used: int | None, total: int | None) -> str:
    if total is None or used is None:
        return NOT_AVAILABLE
    if total == 0:
        return "None configured"
    return f"{format_bytes(used)} of {format_bytes(total)} ({100 * used / total:.0f}%)"


def format_uptime(seconds: float | None) -> str:
    if seconds is None:
        return NOT_AVAILABLE
    minutes = int(seconds // 60)
    return f"{minutes // 1440}d {minutes // 60 % 24}h {minutes % 60}m"


def format_load(load: tuple[float, float, float] | None) -> str:
    return NOT_AVAILABLE if load is None else "  ".join(f"{item:.2f}" for item in load)


def format_report(sample: Sample) -> str:
    lines = [f"Operating system: {OS_NAMES.get(sample.os_kind, sample.os_kind)}",
             f"Uptime: {format_uptime(sample.uptime)}",
             f"Load: {format_load(sample.load)}",
             f"CPU: {format_percent(sample.cpu_percent)}",
             "Cores: " + (", ".join(format_percent(item) for item in sample.core_percent)
                          or NOT_AVAILABLE),
             f"Memory: {format_usage(sample.mem_used, sample.mem_total)}",
             f"Swap: {format_usage(sample.swap_used, sample.swap_total)}",
             "Disks:" + ("" if sample.disks else f" {NOT_AVAILABLE}")]
    lines += [f"  {disk.mount}: {format_usage(disk.used, disk.total)}, read {format_rate(disk.read_rate)}, "
              f"write {format_rate(disk.write_rate)}" for disk in sample.disks]
    lines.append("Network:" + ("" if sample.interfaces else f" {NOT_AVAILABLE}"))
    lines += [f"  {item.name}: in {format_rate(item.rx_rate)} ({format_bytes(item.rx_total)} total), "
              f"out {format_rate(item.tx_rate)} ({format_bytes(item.tx_total)} total)"
              for item in sample.interfaces]
    lines.append("TCP connections: " + (NOT_AVAILABLE if sample.tcp is None else ", ".join(
        f"{key} {value}" for key, value in sorted(sample.tcp.items()))))
    lines.append("Top processes:" + ("" if sample.processes else f" {NOT_AVAILABLE}"))
    lines += [f"  {item.pid} {item.user or NOT_AVAILABLE} CPU {format_percent(item.cpu)} "
              f"memory {format_percent(item.memory) if item.rss is None else format_bytes(item.rss)} "
              f"{item.name}" for item in sample.processes or []]
    text = "\n".join(lines)
    return "".join(char for char in text if char == "\n" or not _has_control(char))


def sample_to_dict(sample: Sample) -> dict:
    data = asdict(sample)
    for key in ("cpu_ticks", "io_counters", "clock"):
        data.pop(key)
    for disk in data["disks"]:
        disk.pop("io_key")
    return data


# --------------------------------------------------------------------------- containers, SFTP

@dataclass(frozen=True)
class Container:
    engine: str
    id: str
    name: str
    image: str
    state: str
    status: str


_CONTAINER_FORMAT = r"{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.State}}\t{{.Status}}"
_CONTAINER_SCRIPT = f"""
for engine in docker podman; do
if command -v $engine >/dev/null 2>&1; then
echo "@@$engine"
$engine ps -a --format '{_CONTAINER_FORMAT}'
return $?
fi
done
echo @@none
"""


def parse_containers(text: str) -> list[Container]:
    containers = []
    for engine, lines in split_sections(text).items():
        if engine not in ("docker", "podman"):
            continue
        for line in lines:
            parts = line.split("\t")
            if len(parts) == 5 and _CONTAINER_ID.fullmatch(parts[0]):
                containers.append(Container(engine, *parts))
    return containers


@dataclass(frozen=True)
class RemoteEntry:
    name: str
    kind: str  # "dir", "file", "link" or "other"
    size: int | None
    modified: str
    permissions: str


def sftp_quote(path: str) -> str:
    """Quote one path for an sftp batch file; reject anything that could break out of it."""
    if not path or _has_control(path) or "\\" in path:
        raise ValueError("Names containing control characters or backslashes are not supported")
    if path.startswith("-"):
        path = "./" + path
    return '"' + path.replace('"', '\\"') + '"'


def remote_join(directory: str, name: str) -> str:
    if name in ("", ".", "..") or "/" in name or "\\" in name or _has_control(name):
        raise ValueError("That name is not supported")
    return posixpath.join(directory, name)


def safe_local_name(name: str, *, windows: bool | None = None) -> str:
    """Return ``name`` only if it is a single harmless path component on this computer."""
    windows = os.name == "nt" if windows is None else windows
    bad = name in ("", ".", "..") or "/" in name or "\\" in name or _has_control(name)
    if windows and not bad:
        stem = name.split(".")[0].rstrip().upper()
        bad = (any(char in name for char in ':<>"|?*') or name != name.rstrip(" .") or
               ntpath.basename(name) != name or
               bool(re.fullmatch(r"CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[0-9¹²³]", stem)))
    if bad:
        raise ValueError(f"The remote name {name!r} cannot be used as a local file name")
    return name


_LS_LINE = re.compile(r"^([-dlcbps])([rwxsStTl-]{9})\S*\s+\S+\s+\S+\s+\S+\s+(\d+)\s+"
                      r"([A-Z][a-z]{2}\s+\d+\s+[\d:]+)\s(.*)$")


def parse_sftp_listing(text: str, directory: str) -> list[RemoteEntry]:
    entries = []
    prefix = directory.rstrip("/") + "/"
    for line in text.splitlines():
        match = _LS_LINE.match(line.rstrip("\r"))
        if not match or line.startswith("sftp>"):
            continue
        kind, permissions, size, modified, name = match.groups()
        if name.startswith(prefix):
            name = name[len(prefix):]
        if name in ("", ".", "..") or "/" in name:
            continue
        entries.append(RemoteEntry(name, {"d": "dir", "-": "file", "l": "link"}.get(kind, "other"),
                                   int(size), " ".join(modified.split()), kind + permissions))
    entries.sort(key=lambda item: (item.kind != "dir", item.name.casefold()))
    return entries


# --------------------------------------------------------------------------- client

@dataclass(frozen=True)
class SnippetResult:
    server: str
    exit_code: int | None
    output: str
    truncated: bool = False
    timed_out: bool = False


class SshClient:
    """Every remote operation, always non-interactive and strictly host-key checked."""

    def __init__(self, runner: Runner | None = None, *, which: Callable[[str], str | None] = shutil.which,
                 platform: str | None = None, extra_options: Sequence[str] = ()):
        self.runner = runner or Runner()
        self.which = which
        self.platform = platform or sys.platform
        self.extra_options = tuple(extra_options)  # ssh -o pairs, used by the integration test
        self._os: dict[tuple, str] = {}
        self._control_dir: str | None = None
        self._masters: dict[tuple, ServerProfile] = {}
        self._lock = threading.Lock()

    def _tool(self, name: str) -> str:
        path = self.which(name)
        if not path:
            raise RemoteError("missing", SSH_MISSING_MESSAGE)
        return path

    def _control_path(self) -> str | None:
        """Connection sharing keeps one login per server; Windows OpenSSH does not offer it."""
        if self.platform == "win32":
            return None
        with self._lock:
            if self._control_dir is None:
                base = tempfile.gettempdir()
                # Unix socket paths are limited to about 100 bytes.
                self._control_dir = tempfile.mkdtemp(prefix="aia-ssh-",
                                                     dir=base if len(base) < 30 else "/tmp")
            return os.path.join(self._control_dir, "%C")

    def _options(self, profile: ServerProfile, *, share: bool = True) -> list[str]:
        options = [*self.extra_options]
        for value in ("BatchMode=yes", "StrictHostKeyChecking=yes", "UpdateHostKeys=no",
                      "ConnectTimeout=8", "ConnectionAttempts=1", "ServerAliveInterval=5",
                      "ServerAliveCountMax=3", "ClearAllForwardings=yes", "ForwardAgent=no",
                      "ForwardX11=no", "PermitLocalCommand=no"):
            options += ["-o", value]
        control = self._control_path() if share else None
        if control:
            key = (profile.username, profile.host, profile.port, profile.identity_file)
            with self._lock:
                self._masters[key] = profile
            # The identity is part of the socket name so profiles never share a login by accident.
            suffix = hashlib.sha256(profile.identity_file.encode()).hexdigest()[:6]
            control_options = ["ControlMaster=auto", "ControlPersist=60",
                               f"ControlPath={control}-{suffix}"]
        else:
            control_options = ["ControlMaster=no", "ControlPath=none"]
        for value in control_options:
            options += ["-o", value]
        if profile.identity_file:
            options += ["-i", os.path.expanduser(profile.identity_file)]
        return options

    def ssh_argv(self, profile: ServerProfile, command: str, *, share: bool = True) -> list[str]:
        return [self._tool("ssh"), "-T", *self._options(profile, share=share),
                "-p", str(profile.port), "-l", profile.username, "--", profile.host, command]

    def run(self, profile: ServerProfile, command: str, *, input_text: str | None = None,
            timeout: float = 30, limit: int = MAX_OUTPUT_BYTES) -> CommandResult:
        try:
            return self.runner.run(self.ssh_argv(profile, command), input_text=input_text,
                                   timeout=timeout, limit=limit)
        except OSError as error:
            raise RemoteError("failed", f"Could not start ssh: {error}") from error

    def detect_os(self, profile: ServerProfile) -> str:
        key = (profile.username, profile.host, profile.port)
        if key in self._os:
            return self._os[key]
        result = self.run(profile, "uname -s", limit=4096)
        if result.returncode in (255, -1) or result.timed_out:
            raise classify_failure(result)
        name = result.stdout.strip().lower()
        if result.returncode == 0 and name in ("linux", "darwin", "freebsd"):
            kind = name
        elif result.returncode == 0 and name.startswith(("mingw", "msys", "cygwin")):
            kind = "windows"
        else:
            probe = self.run(profile, powershell_command("$env:OS"), limit=4096)
            if "Windows_NT" not in probe.stdout:
                raise RemoteError("unsupported", "This operating system is not supported for monitoring")
            kind = "windows"
        self._os[key] = kind
        return kind

    def sample(self, profile: ServerProfile) -> Sample:
        kind = self.detect_os(profile)
        command, script = sample_invocation(kind)
        result = self.run(profile, command, input_text=script, timeout=30)
        if result.returncode in (255, -1) or result.timed_out:
            raise classify_failure(result)
        if "@@end" not in result.stdout:
            raise classify_failure(result) if result.returncode else RemoteError(
                "failed", "The server returned an incomplete sample")
        return PARSERS[kind](result.stdout)

    def probe(self, profile: ServerProfile, interval: float = 1.0,
              sleep: Callable[[float], object] = time.sleep) -> Sample:
        """Two samples, so that CPU and throughput can be reported."""
        first = self.sample(profile)
        started = time.monotonic()
        sleep(interval)
        second = self.sample(profile)
        return apply_rates(first, second, time.monotonic() - started)

    def monitor(self, profile: ServerProfile, stop: threading.Event,
                interval: float = MONITOR_INTERVAL) -> Iterator[Sample]:
        """Yield samples until stopped. Never overlapping; one SSH login is reused."""
        kind = self.detect_os(profile)
        previous, previous_time = None, 0.0

        def finish(sample):
            nonlocal previous, previous_time
            now = time.monotonic()
            apply_rates(previous, sample, now - previous_time if previous else None)
            previous, previous_time = sample, now
            return sample

        if self.platform != "win32":
            while not stop.is_set():
                started = time.monotonic()
                yield finish(self.sample(profile))
                stop.wait(max(0.5, interval - (time.monotonic() - started)))
            return
        command, script = stream_invocation(kind, int(interval))
        buffer: list[str] = []
        size = 0
        for line in self.runner.stream(self.ssh_argv(profile, command), input_text=script,
                                       stop=stop, timeout=interval + 30):
            marker = line.rstrip("\r\n")
            if marker == "@@begin":
                buffer, size = [], 0
            size += len(line)
            if size > MAX_OUTPUT_BYTES:
                raise RemoteError("failed", "The server sent an oversized sample")
            buffer.append(line)
            if marker == "@@end":
                yield finish(PARSERS[kind]("".join(buffer)))
                buffer, size = [], 0

    # containers -------------------------------------------------------------

    def containers(self, profile: ServerProfile) -> list[Container]:
        if self.detect_os(profile) == "windows":
            result = self.run(profile, f'docker ps -a --format "{_CONTAINER_FORMAT}"')
            text = "@@docker\n" + result.stdout
        else:
            result = self.run(profile, "sh -s", input_text=_sh(_CONTAINER_SCRIPT))
            text = result.stdout
        if result.returncode or result.timed_out:
            raise classify_failure(result)
        if "none" in split_sections(text):
            raise RemoteError("unsupported", "Neither docker nor podman was found on the server")
        return parse_containers(text)

    def container_action(self, profile: ServerProfile, container: Container, action: str) -> None:
        if container.engine not in ("docker", "podman") or action not in CONTAINER_ACTIONS:
            raise ValueError("Unsupported container action")
        identifier = validate_container_id(container.id)
        result = self.run(profile, f"{container.engine} {action} {identifier}", timeout=90)
        if result.returncode or result.timed_out:
            raise classify_failure(result)

    # snippets ---------------------------------------------------------------

    def run_command(self, profile: ServerProfile, command: str, timeout: float = 60) -> SnippetResult:
        try:
            result = self.run(profile, validate_command(command), timeout=timeout,
                              limit=SNIPPET_OUTPUT_BYTES)
        except RemoteError as error:
            return SnippetResult(profile.name, None, str(error))
        output = result.stdout
        if result.stderr:
            output += ("\n" if output and not output.endswith("\n") else "") + result.stderr
        if result.returncode == 255:
            output += f"\n{classify_failure(result)}"
        return SnippetResult(profile.name, None if result.timed_out else result.returncode,
                             output, result.truncated, result.timed_out)

    def run_on_servers(self, profiles: Sequence[ServerProfile], command: str, *, timeout: float = 60,
                       on_result: Callable[[SnippetResult], None] | None = None) -> list[SnippetResult]:
        validate_command(command)

        def one(profile):
            result = self.run_command(profile, command, timeout)
            if on_result:
                on_result(result)
            return result

        with ThreadPoolExecutor(max_workers=SNIPPET_PARALLELISM) as pool:
            return list(pool.map(one, profiles))

    # host keys --------------------------------------------------------------

    def _ssh_config(self, profile: ServerProfile) -> dict[str, list[str]]:
        argv = [self._tool("ssh"), "-G", *self.extra_options, "-p", str(profile.port),
                "-l", profile.username, "--", profile.host]
        result = self.runner.run(argv, timeout=10)
        if result.returncode:
            raise classify_failure(result)
        config: dict[str, list[str]] = {}
        for line in result.stdout.splitlines():
            key, _, value = line.partition(" ")
            config.setdefault(key.lower(), []).append(value.strip())
        return config

    def check_host_key(self, profile: ServerProfile) -> HostKeyReport:
        """Fetch the server's keys and compare them with known_hosts. Writes nothing."""
        config = self._ssh_config(profile)

        def one(key, default=""):
            return config.get(key, [default])[0]

        host = validate_host(one("hostname", profile.host))
        port = validate_port(one("port", str(profile.port)))
        alias = one("hostkeyalias")
        token = (validate_host(alias) if alias else host if port == 22 else f"[{host}]:{port}").lower()
        files = []
        for key in ("userknownhostsfile", "globalknownhostsfile"):
            # ssh -G separates several files with spaces.
            files += [Path(os.path.expanduser(item)) for item in one(key).split()
                      if item.lower() not in ("none", "/dev/null", "nul")]
        user_files = one("userknownhostsfile").split()
        target = Path(os.path.expanduser(user_files[0] if user_files else "~/.ssh/known_hosts"))
        keygen = self._tool("ssh-keygen")
        known: list[tuple[str, HostKey]] = []
        for path in files:
            if not path.is_file():
                continue
            found = self.runner.run([keygen, "-F", token, "-f", str(path)], timeout=10)
            # 0 = found, 1 = not found; anything else means the file could not be checked.
            if found.returncode not in (0, 1) or found.timed_out or found.truncated:
                return HostKeyReport("unverifiable", token, target,
                                     message=f"Existing entries in {path} could not be checked.")
            known += parse_key_lines(found.stdout)
            if found.returncode == 0 and not parse_key_lines(found.stdout):
                return HostKeyReport("unverifiable", token, target,
                                     message=f"{path} holds an entry for this host that cannot be read.")
        if any(one(key, "none").lower() != "none" for key in ("proxyjump", "proxycommand")):
            return HostKeyReport("unverifiable", token, target, message=(
                "Your SSH configuration reaches this host through a proxy, so its key cannot be "
                "fetched here. Connect once with ssh in a terminal to verify it."))
        scan = self.runner.run([self._tool("ssh-keyscan"), "-T", "8", "-p", str(port), "-t",
                                "ed25519,ecdsa,rsa", "--", host], timeout=40)
        keys = tuple(dict.fromkeys(key for marker, key in parse_key_lines(scan.stdout) if not marker))
        if not keys:
            raise RemoteError("failed", "No host key was received. Check the address, port and SSH service.")
        status = compare_host_keys(known, list(keys))
        message = {
            "new": "This host is not in known_hosts yet. Compare a fingerprint with one obtained "
                   "from the server itself before approving.",
            "trusted": "The server's key matches your known_hosts. Nothing needs to change.",
            "changed": "WARNING: the server presented a key that does not match known_hosts. This can "
                       "mean interception or a reinstalled server. Nothing was changed; the "
                       "connection stays refused.",
            "unverifiable": "known_hosts holds a revoked or certificate-authority entry for this host. "
                            "Nothing was changed.",
        }[status]
        return HostKeyReport(status, token, target, keys, message)

    def trust_host_key(self, profile: ServerProfile, approved: HostKeyReport) -> None:
        """Append exactly the approved keys, only for a host that still has no entry."""
        if approved.status != "new" or not approved.keys:
            raise RemoteError("host_changed", "Only the key of a new host can be added")
        current = self.check_host_key(profile)
        if current.status != "new" or current.token != approved.token or \
                not set(approved.keys) <= set(current.keys):
            raise RemoteError("host_changed", "The host key or known_hosts changed since it was shown. "
                              "Nothing was added.")
        path = approved.known_hosts
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        lines = "".join(f"{approved.token} {key.key_type} {key.blob}\n" for key in approved.keys)
        descriptor = os.open(path, os.O_RDWR | os.O_CREAT | os.O_APPEND | getattr(os, "O_BINARY", 0), 0o600)
        with os.fdopen(descriptor, "a+b") as stream:
            if stream.seek(0, os.SEEK_END):
                stream.seek(-1, os.SEEK_END)
                if stream.read(1) != b"\n":
                    lines = "\n" + lines
            stream.write(lines.encode("ascii"))

    # SFTP -------------------------------------------------------------------

    def sftp_argv(self, profile: ServerProfile) -> list[str]:
        host = f"[{profile.host}]" if ":" in profile.host else profile.host
        return [self._tool("sftp"), "-q", *self._options(profile), "-P", str(profile.port),
                "-o", f"User={profile.username}", "-b", "-", "--", host]

    def _sftp(self, profile: ServerProfile, commands: list[str], *, cwd: str | None = None,
              timeout: float = 60) -> str:
        try:
            result = self.runner.run(self.sftp_argv(profile), input_text="".join(
                f"{line}\n" for line in commands), timeout=timeout, limit=4 * MAX_OUTPUT_BYTES, cwd=cwd)
        except OSError as error:
            raise RemoteError("failed", f"Could not start sftp: {error}") from error
        if result.returncode or result.timed_out:
            raise classify_failure(result)
        if result.truncated:
            raise RemoteError("failed", "The folder listing is too large to show")
        return result.stdout

    def sftp_home(self, profile: ServerProfile) -> str:
        output = self._sftp(profile, ["pwd"])
        match = re.search(r"^Remote working directory: (.*)$", output, re.M)
        if not match:
            raise RemoteError("failed", "The server did not report its working folder")
        return match[1].rstrip("\r")

    def sftp_list(self, profile: ServerProfile, directory: str) -> list[RemoteEntry]:
        # "cd" then a bare listing avoids any pattern expansion of the folder name.
        output = self._sftp(profile, [f"cd {sftp_quote(directory)}", "ls -lan"])
        return parse_sftp_listing(output, directory)

    def sftp_download(self, profile: ServerProfile, remote: str, destination_dir: Path) -> Path:
        name = safe_local_name(posixpath.basename(remote))
        destination = Path(destination_dir) / name
        # sftp only ever sees a generated local name, so the remote name never reaches local paths.
        with tempfile.TemporaryDirectory(prefix=".download-", dir=destination_dir) as staging:
            self._sftp(profile, [f"get {sftp_quote(remote)} ./part"], cwd=staging, timeout=3600)
            partial = Path(staging) / "part"
            if not partial.is_file():
                raise RemoteError("failed", "Nothing was downloaded")
            os.replace(partial, destination)
        return destination

    def sftp_upload(self, profile: ServerProfile, source: Path, directory: str) -> None:
        source = Path(source).resolve()
        if not source.is_file():
            raise ValueError("Choose a file to upload")
        remote = remote_join(directory, source.name)
        self._sftp(profile, [f"put {sftp_quote('./' + source.name)} {sftp_quote(remote)}"],
                   cwd=str(source.parent), timeout=3600)

    def sftp_mkdir(self, profile: ServerProfile, directory: str, name: str) -> None:
        self._sftp(profile, [f"mkdir {sftp_quote(remote_join(directory, name))}"])

    def sftp_rename(self, profile: ServerProfile, directory: str, old: str, new: str) -> None:
        self._sftp(profile, [f"rename {sftp_quote(remote_join(directory, old))} "
                             f"{sftp_quote(remote_join(directory, new))}"])

    def sftp_delete(self, profile: ServerProfile, directory: str, name: str, is_dir: bool) -> None:
        verb = "rmdir" if is_dir else "rm"
        self._sftp(profile, [f"{verb} {sftp_quote(remote_join(directory, name))}"])

    # ------------------------------------------------------------------------

    def close(self) -> None:
        """Kill running children, end shared connections and remove the private socket folder."""
        self.runner.close()
        with self._lock:
            masters, directory = list(self._masters.values()), self._control_dir
            self._masters, self._control_dir = {}, None
        if not directory:
            return
        ssh = self.which("ssh")
        for profile in masters:
            suffix = hashlib.sha256(profile.identity_file.encode()).hexdigest()[:6]
            if not ssh:
                break
            try:
                subprocess.run([ssh, *self.extra_options, "-o",
                                f"ControlPath={os.path.join(directory, '%C')}-{suffix}", "-O", "exit",
                                "-p", str(profile.port), "-l", profile.username, "--", profile.host],
                               capture_output=True, timeout=3, check=False, stdin=subprocess.DEVNULL)
            except (OSError, subprocess.TimeoutExpired):
                pass
        shutil.rmtree(directory, ignore_errors=True)


def parse_target(text: str) -> tuple[str, str]:
    """Split ``user@host`` and validate both halves."""
    user, separator, host = text.rpartition("@")
    if not separator:
        raise ValueError("Use a saved server name or user@host")
    return validate_user(user), validate_host(host.strip("[]"))

"""Gzip and Zstandard capture compression with bounded decompression."""

from __future__ import annotations

import gzip
import importlib
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

ZSTD_LEVELS = (1, 19)
_CLI_TIMEOUT = 120


def zstd_backend() -> str:
    """Return "module" (Python 3.14 compression.zstd), "cli" (zstd binary) or ""."""
    try:
        importlib.import_module("compression.zstd")
        return "module"
    except ImportError:
        pass
    return "cli" if shutil.which("zstd") else ""


def _require_backend() -> str:
    backend = zstd_backend()
    if not backend:
        raise RuntimeError("Zstandard needs Python 3.14 or the zstd command-line tool; neither is available")
    return backend


def zstd_compress(data: bytes, level: int = 3) -> bytes:
    if isinstance(level, bool) or not ZSTD_LEVELS[0] <= level <= ZSTD_LEVELS[1]:
        raise ValueError(f"Zstandard level must be from {ZSTD_LEVELS[0]} to {ZSTD_LEVELS[1]}")
    if _require_backend() == "module":
        return importlib.import_module("compression.zstd").compress(data, level=level)
    result = subprocess.run(["zstd", f"-{level}", "-q", "-c"], input=data, capture_output=True,
                            timeout=_CLI_TIMEOUT, check=False)
    if result.returncode:
        raise RuntimeError("zstd could not compress the capture")
    return result.stdout


def zstd_decompress(data: bytes, limit: int) -> bytes:
    """Decompress Zstandard data; raise ValueError if the output would exceed *limit*."""
    if _require_backend() == "module":
        module = importlib.import_module("compression.zstd")
        decompressor = module.ZstdDecompressor()
        output = decompressor.decompress(data, max_length=limit + 1)
    else:
        process = subprocess.Popen(["zstd", "-d", "-q", "-c"], stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        try:
            output, _ = process.communicate(data, timeout=_CLI_TIMEOUT)
        except subprocess.TimeoutExpired:
            process.kill()
            raise RuntimeError("zstd decompression timed out") from None
        if process.returncode:
            raise ValueError("invalid Zstandard data")
    if len(output) > limit:
        raise ValueError("expanded capture data exceeds the analysis limit")
    return output


def read_capture_bytes(path: Path, limit: int) -> bytes:
    suffix = path.suffix.lower()
    if suffix == ".zst":
        raw = path.read_bytes() if path.stat().st_size <= limit else b""
        if not raw:
            raise ValueError("compressed capture exceeds the analysis limit")
        return zstd_decompress(raw, limit)
    opener = gzip.open if suffix == ".gz" else open
    with opener(path, "rb") as stream:
        content = stream.read(limit + 1)
    if len(content) > limit:
        raise ValueError(f"expanded capture data exceeds the {limit // (1024 * 1024)} MiB analysis limit")
    return content


def save_capture_copy(source: Path, destination: Path, level: int = 3) -> None:
    """Write a copy of *source* to *destination*, compressing by its extension (.gz, .zst, else plain)."""
    from .packet_tools import MAX_CAPTURE_BYTES
    content = read_capture_bytes(source, MAX_CAPTURE_BYTES)
    suffix = destination.suffix.lower()
    if suffix == ".gz":
        payload = gzip.compress(content, compresslevel=6)
    elif suffix == ".zst":
        payload = zstd_compress(content, level)
    else:
        payload = content
    descriptor, temporary = tempfile.mkstemp(dir=destination.parent, prefix=".capture-", suffix=".tmp")
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(payload)
        os.replace(temporary, destination)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise

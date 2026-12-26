"""GELF over UDP: chunk reassembly, decompression, field access."""

from __future__ import annotations

import gzip
import json
import time
import zlib

CHUNK_MAGIC = b"\x1e\x0f"
CHUNK_TIMEOUT_S = 5.0


class ChunkBuffer:
    """Reassembles chunked GELF datagrams (per message id, per sender)."""

    def __init__(self) -> None:
        self.parts: dict[tuple[str, bytes], tuple[float, int, dict[int, bytes]]] = {}

    def add(self, sender: str, data: bytes) -> bytes | None:
        if len(data) < 12:
            return None
        msg_id, seq, total = data[2:10], data[10], data[11]
        if total == 0 or total > 128 or seq >= total:
            return None
        key = (sender, msg_id)
        started, _, got = self.parts.get(key, (time.monotonic(), total, {}))
        got[seq] = data[12:]
        if len(got) == total:
            self.parts.pop(key, None)
            return b"".join(got[i] for i in range(total))
        self.parts[key] = (started, total, got)
        return None

    def expire(self) -> int:
        now = time.monotonic()
        old = [k for k, (t, _, _) in self.parts.items() if now - t > CHUNK_TIMEOUT_S]
        for k in old:
            del self.parts[k]
        return len(old)


def decode_payload(data: bytes) -> dict | None:
    """Decode one complete (non-chunked) GELF payload into a dict, or None."""
    try:
        if data[:2] == b"\x1f\x8b":
            data = gzip.decompress(data)
        elif data[:1] == b"\x78":
            data = zlib.decompress(data)
        msg = json.loads(data)
    except (OSError, zlib.error, ValueError, UnicodeDecodeError):
        return None
    return msg if isinstance(msg, dict) else None


def field(msg: dict, name: str, default=None):
    """Read an additional field whether it arrives as '_name' (GELF) or 'name'."""
    v = msg.get("_" + name)
    if v is None:
        v = msg.get(name)
    return default if v is None else v

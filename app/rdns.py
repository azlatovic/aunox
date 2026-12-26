"""Reverse DNS (PTR) for addresses on the graph: slow, in the background, cached by the record's TTL.

A small DNS client of its own because the standard library does not return TTLs.
Found names are kept for the record's TTL, "no name" answers for the negative
TTL from the SOA record (RFC 2308), both clamped to [min_ttl, max_ttl]; a server
that does not answer is retried after `retry` seconds, doubling up to 6 h.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import random
import struct
import time
from pathlib import Path

log = logging.getLogger("aunox.rdns")

SCHEMA = """
CREATE TABLE IF NOT EXISTS rdns (ip TEXT PRIMARY KEY, name TEXT, status TEXT, checked INTEGER,
  expires INTEGER, fails INTEGER, last_used INTEGER);
"""


def ptr_name(ip: str) -> str:
    a = ipaddress.ip_address(ip)
    return a.reverse_pointer


def build_query(qid: int, name: str, rtype: int = 12) -> bytes:
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.rstrip(".").split(".")) + b"\x00"
    return struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + q + struct.pack(">HH", rtype, 1)


def _read_name(msg: bytes, off: int) -> tuple[str, int]:
    labels, jumped, end, hops = [], False, off, 0
    while True:
        if off >= len(msg) or hops > 64:
            raise ValueError("bad name")
        n = msg[off]
        if n == 0:
            off += 1
            break
        if n & 0xC0 == 0xC0:
            ptr = struct.unpack(">H", msg[off:off + 2])[0] & 0x3FFF
            if not jumped:
                end = off + 2
            off, jumped, hops = ptr, True, hops + 1
            continue
        labels.append(msg[off + 1:off + 1 + n].decode("ascii", "replace"))
        off += 1 + n
    return ".".join(labels), (end if jumped else off)


def parse_response(msg: bytes, qid: int) -> tuple[str, str, int]:
    """Return (status, name, ttl): status ok | none | fail."""
    if len(msg) < 12:
        return ("fail", "", 0)
    rid, flags, qd, an, ns, _ = struct.unpack(">HHHHHH", msg[:12])
    if rid != qid or not flags & 0x8000:
        return ("fail", "", 0)
    rcode = flags & 0x000F
    if rcode not in (0, 3):           # SERVFAIL, REFUSED, ...
        return ("fail", "", 0)
    off = 12
    for _ in range(qd):
        _, off = _read_name(msg, off)
        off += 4
    for _ in range(an):
        _, off = _read_name(msg, off)
        rtype, _, ttl, rdlen = struct.unpack(">HHIH", msg[off:off + 10])
        off += 10
        if rtype == 12:
            name, _ = _read_name(msg, off)
            return ("ok", name.lower(), ttl)
        off += rdlen
    neg = 0
    for _ in range(ns):              # negative caching TTL: min(SOA TTL, SOA minimum)
        _, off = _read_name(msg, off)
        rtype, _, ttl, rdlen = struct.unpack(">HHIH", msg[off:off + 10])
        off += 10
        if rtype == 6 and rdlen >= 20:
            minimum = struct.unpack(">I", msg[off + rdlen - 4:off + rdlen])[0]
            neg = min(ttl, minimum)
        off += rdlen
    return ("none", "", neg)


def parse_a(msg: bytes, qid: int) -> tuple[str, list[str], int]:
    """Return (status, IPv4 addresses, ttl), following CNAMEs that are in the answer."""
    if len(msg) < 12:
        return ("fail", [], 0)
    rid, flags, qd, an, _, _ = struct.unpack(">HHHHHH", msg[:12])
    if rid != qid or not flags & 0x8000 or flags & 0x000F not in (0, 3):
        return ("fail", [], 0)
    off, ips, ttls = 12, [], []
    for _ in range(qd):
        _, off = _read_name(msg, off)
        off += 4
    for _ in range(an):
        _, off = _read_name(msg, off)
        rtype, _, ttl, rdlen = struct.unpack(">HHIH", msg[off:off + 10])
        off += 10
        ttls.append(ttl)
        if rtype == 1 and rdlen == 4:
            ips.append(".".join(str(b) for b in msg[off:off + 4]))
        off += rdlen
    return ("ok" if ips else "none", ips, min(ttls, default=0))


def nameservers(path: str = "/etc/resolv.conf") -> list[str]:
    out = []
    try:
        for line in Path(path).read_text().splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0] == "nameserver":
                out.append(parts[1])
    except OSError:
        pass
    return out or ["127.0.0.1"]


class _Proto(asyncio.DatagramProtocol):
    def __init__(self, fut: asyncio.Future):
        self.fut = fut

    def datagram_received(self, data, addr):
        if not self.fut.done():
            self.fut.set_result(data)

    def error_received(self, exc):
        if not self.fut.done():
            self.fut.set_exception(exc)


async def lookup(ip: str, server: str, timeout: float = 2.0) -> tuple[str, str, int]:
    return await _ask(ptr_name(ip), 12, parse_response, ("fail", "", 0), server, timeout)


async def lookup_a(name: str, server: str, timeout: float = 2.0) -> tuple[str, list[str], int]:
    return await _ask(name, 1, parse_a, ("fail", [], 0), server, timeout)


async def _ask(name: str, rtype: int, parse, failed, server: str, timeout: float):
    loop = asyncio.get_running_loop()
    qid = random.randint(0, 0xFFFF)
    fut = loop.create_future()
    fam = 10 if ":" in server else 2
    tr, _ = await loop.create_datagram_endpoint(lambda: _Proto(fut), remote_addr=(server, 53), family=fam)
    try:
        tr.sendto(build_query(qid, name, rtype))
        data = await asyncio.wait_for(fut, timeout)
        return parse(data, qid)
    except (asyncio.TimeoutError, OSError, ValueError, struct.error):
        return failed
    finally:
        tr.close()


class Resolver:
    """Cache + background worker. want() is called with addresses worth a name, most important first."""

    def __init__(self, db, settings):
        self.db = db
        self.s = settings
        db.executescript(SCHEMA)
        self.cache: dict[str, dict] = {}
        for ip, name, status, checked, expires, fails, last_used in db.execute("SELECT * FROM rdns"):
            self.cache[ip] = {"name": name or "", "status": status, "checked": checked, "expires": expires, "fails": fails, "last_used": last_used}
        self.wanted: dict[str, float] = {}
        self.task: asyncio.Task | None = None
        self.done = 0

    @property
    def cfg(self) -> dict:
        return self.s["rdns"]

    def name(self, ip: str) -> str:
        c = self.cache.get(ip)
        return c["name"] if c and c["status"] == "ok" else ""

    def info(self, ip: str) -> dict | None:
        c = self.cache.get(ip)
        return dict(c, ip=ip) if c else None

    def want(self, ip: str, score: float) -> None:
        if not self.cfg.get("enabled", True):
            return
        c = self.cache.get(ip)
        now = time.time()
        if c:
            c["last_used"] = int(now)
            if c["expires"] > now:
                return
        if score > self.wanted.get(ip, -1):
            self.wanted[ip] = score
        if len(self.wanted) > 2000:   # keep the queue small: drop the least important
            for k in sorted(self.wanted, key=self.wanted.get)[:500]:
                del self.wanted[k]

    def _store(self, ip: str, status: str, name: str, ttl: int, now: int) -> None:
        cfg = self.cfg
        old = self.cache.get(ip) or {"fails": 0}
        if status == "fail":
            fails = min(old.get("fails", 0) + 1, 8)
            keep = min(int(cfg.get("retry", 1800)) * 2 ** (fails - 1), 6 * 3600)
            # a failed retry keeps a name found earlier
            name, status = (old.get("name", ""), "ok") if old.get("status") == "ok" else ("", "fail")
        else:
            fails = 0
            keep = max(int(cfg.get("min_ttl", 3600)), min(int(ttl or 0), int(cfg.get("max_ttl", 86400))))
        c = {"name": name, "status": status, "checked": now, "expires": now + keep, "fails": fails, "last_used": now}
        self.cache[ip] = c
        self.db.execute("INSERT OR REPLACE INTO rdns VALUES (?,?,?,?,?,?,?)", (ip, name, status, now, now + keep, fails, now))

    def prune(self, now: int) -> None:
        old = [ip for ip, c in self.cache.items() if c["last_used"] < now - 7 * 86400]
        if len(self.cache) - len(old) > 5000:
            rest = sorted((c["last_used"], ip) for ip, c in self.cache.items() if ip not in old)
            old += [ip for _, ip in rest[:len(rest) - 5000]]
        for ip in old:
            self.cache.pop(ip, None)
            self.db.execute("DELETE FROM rdns WHERE ip = ?", (ip,))

    async def run(self) -> None:
        servers = [self.cfg["server"]] if self.cfg.get("server") else nameservers()
        log.info("reverse DNS via %s", ", ".join(servers))
        last_prune = 0
        while True:
            try:
                rate = max(0.2, float(self.cfg.get("per_second", 2)))
                await asyncio.sleep(1 / rate)
                if not self.cfg.get("enabled", True) or not self.wanted:
                    continue
                ip = max(self.wanted, key=self.wanted.get)
                del self.wanted[ip]
                now = int(time.time())
                c = self.cache.get(ip)
                if c and c["expires"] > now:
                    continue
                status, name, ttl = "fail", "", 0
                for srv in servers[:2]:
                    status, name, ttl = await lookup(ip, srv)
                    if status != "fail":
                        break
                self._store(ip, status, name, ttl, now)
                self.done += 1
                if now - last_prune > 3600:
                    last_prune = now
                    self.prune(now)
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("reverse DNS worker")
                await asyncio.sleep(5)

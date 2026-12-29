"""Services named by the user (FQDNs): their addresses are looked up and shown by name on the graph.

NetFlow holds addresses only, so everything behind one address (a reverse proxy, a CDN) looks the same:
an address with several names carries them all.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import time

from .rdns import lookup_a, nameservers

log = logging.getLogger("aunox.services")
FQDN = re.compile(r"^(?=.{4,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$")
WEB = [80, 443]
KEEP = 24 * 3600      # an address stays with its name this long after DNS last gave it (rotating or dynamic addresses)


class Services:
    def __init__(self, store, settings):
        self.store = store
        self.s = settings
        self.addr: dict[str, dict[str, int]] = {}    # fqdn -> {address: last given by DNS}
        self.next: dict[str, float] = {}
        self.failed: set[str] = set()
        try:
            self.addr = {k: {a: int(t) for a, t in v.items()} for k, v in json.loads(store.meta_get("services", "{}") or "{}").items()}
        except (ValueError, AttributeError):
            pass
        self.wake = asyncio.Event()
        self._map: dict[str, list[str]] = {}
        self.rebuild()

    def items(self) -> list[dict]:
        return self.s.data.get("services") or []

    def rebuild(self) -> None:
        out: dict[str, list[str]] = {}
        ports: dict[str, set[int]] = {}
        for it in self.items():
            for a in self.addr.get(it["name"], {}):
                if a in (it.get("skip") or []):       # switched off in Settings
                    continue
                out.setdefault(a, []).append(it.get("label") or it["name"])
                ports.setdefault(a, set()).update(it.get("ports") or WEB)
        self._map, self._ports = out, ports

    def ports(self, ip: str) -> list[int]:
        return sorted(self._ports.get(ip, ()))

    def names(self, ip: str) -> list[str]:
        return self._map.get(ip, [])

    def addresses(self) -> set[str]:
        return set(self._map)

    def changed(self, dns_changed: bool = False) -> None:
        """The list was edited: forget removed names (all, if another DNS server is asked now), look up everything."""
        keep = set() if dns_changed else {it["name"] for it in self.items()}
        self.addr = {k: v for k, v in self.addr.items() if k in keep}
        self.next = {}
        self.rebuild()
        self.wake.set()

    def view(self) -> list[dict]:
        return [{"name": it["name"], "label": it.get("label", ""), "addresses": sorted(self.addr.get(it["name"], {})),
                 "ports": it.get("ports") or WEB, "skip": it.get("skip") or [],
                 "failed": it["name"] in self.failed} for it in self.items()]

    async def resolve(self, name: str, now: int) -> None:
        servers = nameservers()[:1]
        extra = str(self.s.data.get("services_dns") or "").strip()
        if extra and extra not in servers:
            servers.append(extra)         # the name can have another address outside (split DNS)
        have, ttls, answered = self.addr.setdefault(name, {}), [], False
        for srv in servers:
            status, ips, ttl = await lookup_a(name, srv)
            answered = answered or status != "fail"
            for a in ips:
                have[a] = now
                ttls.append(ttl)
        for a in [a for a, t in have.items() if answered and t < now - KEEP]:
            del have[a]
        (self.failed.discard if have else self.failed.add)(name)
        self.next[name] = now + (max(60, min(min(ttls), 3600)) if ttls else 300)

    async def run(self) -> None:
        while True:
            try:
                self.wake.clear()
                now = int(time.time())
                due = [it["name"] for it in self.items() if self.next.get(it["name"], 0) <= now]
                for name in due:
                    await self.resolve(name, now)
                if due:
                    self.rebuild()
                    self.store.meta_set("services", json.dumps(self.addr))
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("named services")
            try:
                await asyncio.wait_for(self.wake.wait(), 15)
            except asyncio.TimeoutError:
                pass

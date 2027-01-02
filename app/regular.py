"""Regular contacts to the Internet: a machine of ours that calls the same address at even intervals, for hours, with
little data each time. Malware that waits for orders does that; so do televisions, updaters and cloud devices.

- During the first `learn_days` every regular contact found is normal.
- After that a new one is a finding: "unusual" on the graph and the host page. No alarm, no mail.
- Whatever somebody marks as normal stays normal; also when the service moves to another address of the same domain.

Flows are summed by the minute, so a contact every minute cannot be told from a connection that is simply open: only
intervals of two minutes and more are seen. One address of the Internet used by several of our machines is no finding.
"""

from __future__ import annotations

from collections import deque
from statistics import median

SCHEMA = """CREATE TABLE IF NOT EXISTS regular (src TEXT, dst TEXT, port INTEGER, proto TEXT, first INTEGER, last INTEGER,
  every INTEGER, size INTEGER, normal INTEGER, domain TEXT, PRIMARY KEY (src, dst, port))"""
DAY = 86400
MAX_TRACKS = 60000
SKIP_ROLES = ("monitoring", "router", "scanner")


class Regular:
    def __init__(self, store, settings, engine, now: int):
        self.store, self.s, self.engine = store, settings, engine
        store.db.execute(SCHEMA)
        since = store.meta_get("regular_since")
        if not since:
            since = str(now)
            store.meta_set("regular_since", since)
        self.since = int(since)
        self.rows = {tuple(r[:3]): dict(zip(("proto", "first", "last", "every", "size", "normal", "domain"), r[3:]))
                     for r in store.db.execute("SELECT src, dst, port, proto, first, last, every, size, normal, domain FROM regular")}
        # (src, dst, port) -> [proto, last minute, starts of contacts, bytes of each]
        self.tracks: dict[tuple, list] = {}
        self.users: dict[str, dict[str, int]] = {}          # Internet address -> who of ours used it, and when

    @property
    def cfg(self) -> dict:
        return self.s["regular"]

    def learning(self, now: int) -> bool:
        return now < self.since + int(self.cfg["learn_days"]) * DAY

    def minute(self, ts: int, live: dict, probes: dict) -> None:
        """What was seen in one minute: (src, dst, port, proto) -> [connections, bytes]."""
        if not self.cfg.get("enabled", True):
            return
        inside = self.s.is_internal
        for (src, dst, port, proto), v in live.items():
            if inside(dst) or not inside(src) or v[0] <= probes.get((src, dst, port, proto), 0):
                continue
            who = self.users.setdefault(dst, {})
            if src in who or len(who) < 3:                  # more than one is all that matters
                who[src] = ts
            k = (src, dst, port)
            t = self.tracks.get(k)
            if t is None:
                if len(self.tracks) < MAX_TRACKS:
                    self.tracks[k] = [proto, ts, deque([ts], maxlen=200), deque([v[1]], maxlen=200)]
                continue
            if ts - t[1] <= 60:                             # goes on since the minute before: the same contact
                t[3][-1] += v[1]
            else:
                t[2].append(ts)
                t[3].append(v[1])
            t[1] = ts

    def rhythm(self, t: list) -> tuple[int, int] | None:
        """(seconds between contacts, bytes of each), if they come evenly, for long enough, and are small and alike."""
        starts, sizes = list(t[2]), list(t[3])
        if len(starts) < int(self.cfg["min_contacts"]) or starts[-1] - starts[0] < float(self.cfg["min_hours"]) * 3600:
            return None
        gaps = [b - a for a, b in zip(starts, starts[1:])]
        every = int(median(gaps))
        slack = max(60, every * 0.2)
        if every < 120 or sum(abs(g - every) <= slack for g in gaps) < 0.85 * len(gaps):
            return None
        size = int(median(sizes))
        if size > int(self.cfg["max_bytes"]) or sum(abs(b - size) <= max(200, size * 0.5) for b in sizes) < 0.8 * len(sizes):
            return None
        return every, size

    def _domain(self, ip: str) -> str:
        """The last two parts of its name: the same service often comes back from another address."""
        rd = self.engine.rdns
        if rd is None:
            return ""
        rd.want(ip, 1e16)
        return ".".join(rd.name(ip).lower().rstrip(".").split(".")[-2:]) if rd.name(ip) else ""

    def check(self, now: int) -> None:
        """Every ten minutes: which contacts are regular, and which of them are new."""
        for k, t in list(self.tracks.items()):
            if t[1] < now - 6 * 3600:
                del self.tracks[k]
        for dst, who in list(self.users.items()):
            left = {s: ts for s, ts in who.items() if ts >= now - DAY}
            if left:
                self.users[dst] = left
            else:
                del self.users[dst]
        for k, t in list(self.tracks.items()):
            found = self.rhythm(t)
            src, dst, port = k
            if not found or now - t[1] > 3 * found[0] or len(self.users.get(dst, ())) > 1 or self.s.role(src) in SKIP_ROLES:
                continue
            every, size = found
            r, domain = self.rows.get(k), self._domain(dst)
            if r is None:
                known = bool(domain) and any(o["normal"] and o["domain"] == domain for (s, _, p), o in self.rows.items() if s == src and p == port)
                r = self.rows[k] = {"proto": t[0], "first": t[2][0], "last": t[1], "every": every, "size": size,
                                    "normal": int(self.learning(now) or known), "domain": domain}
            r.update(last=t[1], every=every, size=size, domain=domain or r["domain"])
            self._save(k)
            if not r["normal"]:
                self.engine.findings.add_regular(self.view(k), now)

    def view(self, k: tuple) -> dict:
        r, rd = self.rows[k], self.engine.rdns
        name = self.engine.name_of(k[1])
        if name == k[1] and rd is not None and rd.name(k[1]):
            name = rd.name(k[1])
        return {"src": k[0], "dst": k[1], "port": k[2], "name": name, **r}

    def for_host(self, ip: str) -> list[dict]:
        return sorted((self.view(k) for k in list(self.rows) if ip in k[:2]), key=lambda r: (r["normal"], -r["last"]))[:100]

    def mark(self, k: tuple, normal: bool) -> bool:
        if k not in self.rows:
            return False
        self.rows[k]["normal"] = int(normal)
        self._save(k)
        return True

    def _save(self, k: tuple) -> None:
        r = self.rows[k]
        with self.store.lock:
            self.store.db.execute("INSERT OR REPLACE INTO regular (src, dst, port, proto, first, last, every, size, normal, domain) VALUES (?,?,?,?,?,?,?,?,?,?)",
                                  (*k, r["proto"], r["first"], r["last"], r["every"], r["size"], r["normal"], r["domain"]))

    def prune(self, now: int) -> None:
        for k in [k for k, r in self.rows.items() if r["last"] < now - int(self.cfg["keep_days"]) * DAY]:
            del self.rows[k]
            with self.store.lock:
                self.store.db.execute("DELETE FROM regular WHERE src = ? AND dst = ? AND port = ?", k)

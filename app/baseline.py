"""Learned normal traffic.

Every minute the traffic that really happened (connections that got an answer, not bare attempts)
is remembered as (client, server, port). An Internet address on either side is stored as "internet",
so "this PC uses HTTPS to the Internet" is one piece of behaviour, not thousands.

- During the first `learn_days` everything seen is normal.
- After that, something never seen before is "new behaviour": an event on the host page and an
  "unusual" mark on the graph. It becomes normal by itself once it has been seen on
  `normal_after_days` different days, or at once with "Mark as normal" (right-click).
- Administration of one machine from another (`admin_ports`: SSH, RDP, WinBox ...) never becomes normal by
  itself: somebody who is not supposed to be there comes back the next day as well. It needs "Mark as normal".
- Behaviour not seen for `keep_days` is forgotten; what somebody marked by hand is kept for `keep_marked_days`.
- "Not normal" on the host page takes learned behaviour back: it is unusual until marked as normal.
"""

from __future__ import annotations

import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS baseline (src TEXT, dst TEXT, port INTEGER, first INTEGER, last INTEGER,
  days INTEGER, last_day INTEGER, conns INTEGER, confirmed INTEGER, PRIMARY KEY (src, dst, port));
"""
INTERNET = "internet"
DAY = 86400
NORMAL, NOT_NORMAL = 1, 2             # what somebody said about it by hand; 0 = nothing


class Baseline:
    def __init__(self, db, settings, meta_get, meta_set, now: int | None = None):
        self.db = db
        self.s = settings
        db.executescript(SCHEMA)
        now = now or int(time.time())
        since = meta_get("baseline_since")
        if not since:
            since = str(now)
            meta_set("baseline_since", since)
        self.since = int(since)
        self.rows: dict[tuple, list] = {}   # key -> [first, last, days, last_day, conns, confirmed]
        for s, d, p, first, last, days, last_day, conns, conf in db.execute("SELECT * FROM baseline"):
            self.rows[(s, d, p)] = [first, last, days, last_day, conns, conf]
        self.dirty: set[tuple] = set()

    @property
    def cfg(self) -> dict:
        return self.s["baseline"]

    def enabled(self) -> bool:
        return bool(self.cfg.get("enabled", True))

    def learn_end(self) -> int:
        return self.since + int(self.cfg.get("learn_days", 7)) * DAY

    def learning(self, now: int) -> bool:
        return now < self.learn_end()

    def key(self, src: str, dst: str, port: int) -> tuple:
        inside = self.s.is_internal
        return (src if inside(src) else INTERNET, dst if inside(dst) else INTERNET, int(port))

    def is_new(self, k: tuple, now: int) -> bool:
        """Seen after the learning period and not normal yet."""
        r = self.rows.get(k)
        if r is None or r[5] == NORMAL:
            return False
        if r[5] == NOT_NORMAL:
            return True
        return r[0] >= self.learn_end() and (self.is_admin(k) or r[2] < int(self.cfg.get("normal_after_days", 2)))

    def is_admin(self, k: tuple) -> bool:
        """Somebody administers a machine of ours."""
        return k[1] != INTERNET and k[2] in (self.cfg.get("admin_ports") or ())

    def learn(self, ts: int, minute: dict, probes: dict) -> list[tuple]:
        """minute: (src, dst, port, proto) -> [conns, bytes]; probes: same key -> attempts.
        Returns the keys that are new behaviour (empty while learning)."""
        if not self.enabled():
            return []
        day = ts // DAY
        learning = self.learning(ts)
        new = []
        for (src, dst, port, _), v in minute.items():
            conns = v[0]
            if conns <= probes.get((src, dst, port, _), 0):   # only attempts, nothing answered: not behaviour
                continue
            k = self.key(src, dst, port)
            r = self.rows.get(k)
            if r is None:
                if len(self.rows) >= int(self.cfg.get("max_entries", 200000)):
                    continue
                self.rows[k] = [ts, ts, 1, day, conns, 0]
                if not learning:
                    new.append(k)
            else:
                r[1] = ts
                r[4] += conns
                if r[3] != day:
                    if r[5] == NOT_NORMAL:
                        new.append(k)               # said to be wrong, and here it is again: once a day
                    r[2] += 1
                    r[3] = day
            self.dirty.add(k)
        return new

    def mark(self, k: tuple, normal: bool) -> bool:
        r = self.rows.get(k)
        if r is None:
            return False
        r[5] = NORMAL if normal else NOT_NORMAL
        self.dirty.add(k)
        return True

    def confirm_host(self, ip: str, now: int) -> int:
        """Mark all new behaviour of this host, or towards it, as normal."""
        n = 0
        for k, r in self.rows.items():
            if ip in (k[0], k[1]) and self.is_new(k, now):
                r[5] = NORMAL
                self.dirty.add(k)
                n += 1
        return n

    def confirm_all(self, now: int, until: int) -> int:
        """Mark all new behaviour as normal that was first seen up to `until`: what came later has not been looked at."""
        n = 0
        for k, r in self.rows.items():
            if r[0] <= until and self.is_new(k, now):
                r[5] = NORMAL
                self.dirty.add(k)
                n += 1
        return n

    def forget(self, k: tuple) -> None:
        if self.rows.pop(k, None) is not None:
            self.dirty.discard(k)
            with self.db:
                self.db.execute("DELETE FROM baseline WHERE src = ? AND dst = ? AND port = ?", k)

    def flush(self, now: int) -> None:
        if self.dirty:
            rows = [(*k, *self.rows[k]) for k in self.dirty if k in self.rows]
            self.dirty.clear()
            with self.db:   # one transaction, not one per row
                self.db.executemany("INSERT OR REPLACE INTO baseline VALUES (?,?,?,?,?,?,?,?,?)", rows)

    def prune(self, now: int) -> None:
        old = now - int(self.cfg.get("keep_days", 30)) * DAY
        marked = now - int(self.cfg.get("keep_marked_days", 365)) * DAY
        gone = [k for k, r in self.rows.items() if r[1] < (marked if r[5] else old)]
        for k in gone:
            del self.rows[k]
        if gone:
            with self.db:
                self.db.executemany("DELETE FROM baseline WHERE src = ? AND dst = ? AND port = ?", gone)

    def status(self, now: int) -> dict:
        end = self.learn_end()
        new = sum(1 for k in self.rows if self.is_new(k, now))
        return {"enabled": self.enabled(), "learning": self.learning(now), "since": self.since, "learn_end": end,
                "days_left": max(0, -(-(end - now) // DAY)), "entries": len(self.rows), "new": new}

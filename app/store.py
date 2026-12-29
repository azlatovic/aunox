"""SQLite storage: RRD-style round-robin archives plus a small status store.

Archive A: one row per (minute, src, dst, port, proto)      kept 1 h
Archive B: one row per (5 min, src, dst), top ports, peak     kept 8 h
Archive C: one row per (15 min, host), top peers, peak        kept 24 h
Every archive keeps a fixed time span: each write deletes rows that fell out
of it, so the file stops growing once the span is full. B and C are built
from A when their interval closes.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from collections import defaultdict
from pathlib import Path

SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
CREATE TABLE IF NOT EXISTS arc_a (ts INTEGER, src TEXT, dst TEXT, port INTEGER, proto TEXT,
  conns INTEGER, bytes INTEGER, PRIMARY KEY (ts, src, dst, port, proto)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS arc_b (ts INTEGER, src TEXT, dst TEXT, conns INTEGER, bytes INTEGER,
  bw_max REAL, ports TEXT, PRIMARY KEY (ts, src, dst)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS arc_c (ts INTEGER, ip TEXT, conns INTEGER, bytes_out INTEGER, bytes_in INTEGER,
  bw_max REAL, peers TEXT, ports TEXT, PRIMARY KEY (ts, ip)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS hosts (ip TEXT PRIMARY KEY, name TEXT, name_src TEXT, mac TEXT,
  first_seen INTEGER, first_via TEXT, last_seen INTEGER);
CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER, kind TEXT,
  ip TEXT, peer TEXT, text TEXT, data TEXT);
CREATE INDEX IF NOT EXISTS events_ts ON events (ts);
CREATE INDEX IF NOT EXISTS events_ip ON events (ip);
CREATE TABLE IF NOT EXISTS alarms (id INTEGER PRIMARY KEY AUTOINCREMENT, rule TEXT, src TEXT,
  start INTEGER, last INTEGER, count INTEGER, active INTEGER, targets TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS outbox (id INTEGER PRIMARY KEY AUTOINCREMENT, out TEXT, ts INTEGER, msg TEXT);
CREATE TABLE IF NOT EXISTS seen (key INTEGER PRIMARY KEY, ts INTEGER);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
"""

INTERNET_OTHER = "0.0.0.0"   # folded Internet peers


class Store:
    def __init__(self, path: Path, arch: dict, is_internal):
        self.path = path
        self.arch = arch
        self.is_internal = is_internal
        path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        self.db.executescript(SCHEMA)
        self.lock = threading.RLock()

    # ---- spans ----------------------------------------------------------
    def span(self, name: str) -> int:
        a = self.arch[name]
        return int(a["step_s"]) * int(a["slots"])

    def step(self, name: str) -> int:
        return int(self.arch[name]["step_s"])

    # ---- writes ---------------------------------------------------------
    def write_minute(self, ts: int, rows: dict[tuple, list[int]], protected: set[str]) -> None:
        """Store one closed minute in A, prune, and build B / C when their interval closes."""
        with self.lock:
            cur = self.db.cursor()
            cur.execute("BEGIN")
            cur.executemany(
                "INSERT INTO arc_a VALUES (?,?,?,?,?,?,?) ON CONFLICT DO UPDATE SET "
                "conns = conns + excluded.conns, bytes = bytes + excluded.bytes",
                [(ts, s, d, p, pr, v[0], v[1]) for (s, d, p, pr), v in rows.items()])
            end = ts + self.step("a")
            if end % self.step("b") == 0:
                self._build_b(cur, end - self.step("b"), end, protected)
            if end % self.step("c") == 0:
                self._build_c(cur, end - self.step("c"), end, protected)
            now = end
            cur.execute("DELETE FROM arc_a WHERE ts < ?", (now - self.span("a"),))
            cur.execute("DELETE FROM arc_b WHERE ts < ?", (now - self.span("b"),))
            cur.execute("DELETE FROM arc_c WHERE ts < ?", (now - self.span("c"),))
            cur.execute("COMMIT")

    def _fold(self, ip: str, nbytes: int, protected: set[str]) -> str:
        if ip in protected or self.is_internal(ip):
            return ip
        return INTERNET_OTHER if nbytes < int(self.arch.get("fold_bytes", 0)) else ip

    def _build_b(self, cur, start: int, end: int, protected: set[str]) -> None:
        rows = cur.execute("SELECT ts, src, dst, port, proto, conns, bytes FROM arc_a WHERE ts >= ? AND ts < ?", (start, end)).fetchall()
        pair_bytes: dict[tuple, int] = defaultdict(int)
        for _, s, d, _, _, _, b in rows:
            pair_bytes[(s, d)] += b
        agg: dict[tuple, list] = {}
        minute: dict[tuple, dict[int, int]] = defaultdict(lambda: defaultdict(int))
        for t, s, d, p, pr, c, b in rows:
            pb = pair_bytes[(s, d)]
            key = (self._fold(s, pb, protected), self._fold(d, pb, protected))
            a = agg.setdefault(key, [0, 0, defaultdict(int)])
            a[0] += c
            a[1] += b
            a[2][f"{p}/{pr}" if pr else str(p)] += c           # "443/TCP"; rows from before 0.13 have the port only
            minute[key][t] += b
        step_a = self.step("a")
        out = []
        for key, (c, b, ports) in agg.items():
            peak = max(minute[key].values()) * 8 / step_a if minute[key] else 0
            top = dict(sorted(ports.items(), key=lambda x: -x[1])[:6])
            out.append((start, key[0], key[1], c, b, peak, json.dumps(top)))
        cur.executemany("INSERT OR REPLACE INTO arc_b VALUES (?,?,?,?,?,?,?)", out)

    def _build_c(self, cur, start: int, end: int, protected: set[str]) -> None:
        rows = cur.execute("SELECT ts, src, dst, port, conns, bytes FROM arc_a WHERE ts >= ? AND ts < ?", (start, end)).fetchall()
        host: dict[str, dict] = {}
        pair_bytes: dict[tuple, int] = defaultdict(int)
        for _, s, d, _, _, b in rows:
            pair_bytes[(s, d)] += b

        def h(ip):
            return host.setdefault(ip, {"c": 0, "o": 0, "i": 0, "m": defaultdict(int), "peers": defaultdict(int), "ports": defaultdict(int)})

        for t, s, d, p, c, b in rows:
            pb = pair_bytes[(s, d)]
            fs, fd = self._fold(s, pb, protected), self._fold(d, pb, protected)
            for me, peer, out_dir in ((fs, fd, True), (fd, fs, False)):
                if me == INTERNET_OTHER:
                    continue
                x = h(me)
                x["c"] += c
                x["o" if out_dir else "i"] += b
                x["m"][t] += b
                x["peers"][peer] += b
                x["ports"][p] += c
        step_a = self.step("a")
        out = []
        for ip, x in host.items():
            peak = max(x["m"].values()) * 8 / step_a if x["m"] else 0
            peers = dict(sorted(x["peers"].items(), key=lambda v: -v[1])[:10])
            ports = dict(sorted(x["ports"].items(), key=lambda v: -v[1])[:6])
            out.append((start, ip, x["c"], x["o"], x["i"], peak, json.dumps(peers), json.dumps(ports)))
        cur.executemany("INSERT OR REPLACE INTO arc_c VALUES (?,?,?,?,?,?,?,?)", out)

    # ---- status ---------------------------------------------------------
    def upsert_hosts(self, hosts: list[dict]) -> None:
        if not hosts:
            return
        with self.lock:
            self.db.executemany(
                "INSERT INTO hosts VALUES (:ip,:name,:name_src,:mac,:first_seen,:first_via,:last_seen) "
                "ON CONFLICT(ip) DO UPDATE SET name=excluded.name, name_src=excluded.name_src, mac=excluded.mac, "
                "last_seen=excluded.last_seen", hosts)

    def delete_host(self, ip: str) -> None:
        with self.lock:
            self.db.execute("DELETE FROM hosts WHERE ip = ?", (ip,))

    def load_hosts(self) -> list[dict]:
        cur = self.db.execute("SELECT ip, name, name_src, mac, first_seen, first_via, last_seen FROM hosts")
        cols = [c[0] for c in cur.description]
        return [dict(zip(cols, r)) for r in cur.fetchall()]

    def add_event(self, ts: int, kind: str, ip: str, peer: str, text: str, data: dict | None = None) -> None:
        with self.lock:
            self.db.execute("INSERT INTO events (ts, kind, ip, peer, text, data) VALUES (?,?,?,?,?,?)",
                            (ts, kind, ip, peer, text, json.dumps(data or {})))

    def first_time(self, key: str, ts: int) -> bool:
        """Remember a message; False if it was here before (kept 15 days, also over a restart)."""
        k = int.from_bytes(hashlib.blake2b(key.encode(), digest_size=8).digest(), "big", signed=True)
        with self.lock:
            return self.db.execute("INSERT OR IGNORE INTO seen VALUES (?,?)", (k, ts)).rowcount == 1

    def sign_ins(self, since: int) -> list[tuple]:
        """(service, address, how many, last, users) of the sign-ins to cloud services."""
        out: dict[tuple, list] = {}
        for svc, src, user, n, last in self.db.execute(
                "SELECT ip, peer, COALESCE(json_extract(data, '$.user'), '') AS u, COUNT(*), MAX(ts) FROM events "
                "WHERE ts >= ? AND ip LIKE 'm365:%' AND peer != '' AND kind LIKE 'login%' GROUP BY ip, peer, u", (since,)):
            r = out.setdefault((svc, src), [0, 0, set()])
            r[0], r[1] = r[0] + n, max(r[1], last)
            if user:
                r[2].add(user)
        return [(*k, *v) for k, v in out.items()]

    def sign_in_rows(self, ip: str, since: int) -> list[tuple]:
        """(ts, kind, address, user) of every sign-in to one cloud service."""
        return self.db.execute("SELECT ts, kind, peer, COALESCE(json_extract(data, '$.user'), '') FROM events "
                               "WHERE ip = ? AND ts >= ? AND kind LIKE 'login%'", (ip, since)).fetchall()

    def events_for(self, ip: str, since: int, limit: int = 200) -> list[dict]:
        cur = self.db.execute(
            "SELECT ts, kind, ip, peer, text, data FROM events WHERE ts >= ? AND (ip = ? OR peer = ? OR kind = 'restart') "
            "ORDER BY ts DESC LIMIT ?", (since, ip, ip, limit))
        return [{"ts": r[0], "kind": r[1], "ip": r[2], "peer": r[3], "text": r[4], "data": json.loads(r[5] or "{}")} for r in cur]

    def restarts(self, since: int) -> list[int]:
        return [r[0] for r in self.db.execute("SELECT ts FROM events WHERE kind='restart' AND ts >= ? ORDER BY ts", (since,))]

    def save_alarm(self, a: dict) -> int:
        with self.lock:
            if a.get("id"):
                self.db.execute("UPDATE alarms SET last=?, count=?, active=?, targets=?, detail=? WHERE id=?",
                                (a["last"], a["count"], int(a["active"]), json.dumps(a["targets"]), json.dumps(a["detail"]), a["id"]))
                return a["id"]
            cur = self.db.execute("INSERT INTO alarms (rule, src, start, last, count, active, targets, detail) VALUES (?,?,?,?,?,?,?,?)",
                                  (a["rule"], a["src"], a["start"], a["last"], a["count"], int(a["active"]), json.dumps(a["targets"]), json.dumps(a["detail"])))
            return cur.lastrowid

    def load_alarms(self, since: int) -> list[dict]:
        cur = self.db.execute("SELECT id, rule, src, start, last, count, active, targets, detail FROM alarms WHERE last >= ? OR active = 1", (since,))
        return [{"id": r[0], "rule": r[1], "src": r[2], "start": r[3], "last": r[4], "count": r[5], "active": bool(r[6]),
                 "targets": json.loads(r[7] or "{}"), "detail": json.loads(r[8] or "{}")} for r in cur]

    def prune_status(self, now: int, hours: int) -> None:
        cut = now - hours * 3600
        with self.lock:
            self.db.execute("DELETE FROM events WHERE ts < ?", (cut,))
            self.db.execute("DELETE FROM hosts WHERE last_seen < ?", (cut,))
            self.db.execute("DELETE FROM seen WHERE ts < ?", (now - 15 * 86400,))
            self.db.execute("DELETE FROM alarms WHERE active = 0 AND last < ?", (cut,))

    # ---- alarms waiting to be delivered -----------------------------------
    def outbox_put(self, out: str, ts: int, msg: str) -> None:
        with self.lock:
            self.db.execute("INSERT INTO outbox (out, ts, msg) VALUES (?,?,?)", (out, ts, msg))

    def outbox_next(self, out: str) -> tuple | None:
        with self.lock:
            return self.db.execute("SELECT id, ts, msg FROM outbox WHERE out = ? ORDER BY id LIMIT 1", (out,)).fetchone()

    def outbox_done(self, row: int) -> None:
        with self.lock:
            self.db.execute("DELETE FROM outbox WHERE id = ?", (row,))

    def outbox_drop(self, out: str, before: int = 1 << 62) -> int:
        with self.lock:
            return self.db.execute("DELETE FROM outbox WHERE out = ? AND ts < ?", (out, before)).rowcount

    def outbox_waiting(self, out: str) -> int:
        with self.lock:
            return self.db.execute("SELECT COUNT(*) FROM outbox WHERE out = ?", (out,)).fetchone()[0]

    def meta_get(self, key: str, default: str = "") -> str:
        r = self.db.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return r[0] if r else default

    def meta_set(self, key: str, value: str) -> None:
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO meta VALUES (?,?)", (key, value))

    # ---- reads ----------------------------------------------------------
    def rows_a(self, since: int) -> list[tuple]:
        return self.db.execute("SELECT ts, src, dst, port, proto, conns, bytes FROM arc_a WHERE ts >= ?", (since,)).fetchall()

    def rows_b(self, since: int) -> list[tuple]:
        return self.db.execute("SELECT ts, src, dst, conns, bytes, bw_max, ports FROM arc_b WHERE ts >= ?", (since,)).fetchall()

    def rows_c(self, since: int) -> list[tuple]:
        return self.db.execute("SELECT ts, ip, conns, bytes_out, bytes_in, bw_max, peers, ports FROM arc_c WHERE ts >= ?", (since,)).fetchall()

    def latest_ts(self, table: str) -> int:
        r = self.db.execute(f"SELECT MAX(ts) FROM {table}").fetchone()   # table names are internal constants
        return int(r[0]) if r and r[0] is not None else 0

    def stats(self) -> dict:
        out = {}
        for t in ("arc_a", "arc_b", "arc_c", "hosts", "events", "alarms"):
            out[t] = self.db.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
        size = 0
        for suffix in ("", "-wal", "-shm"):
            p = Path(str(self.path) + suffix)
            if p.exists():
                size += p.stat().st_size
        out["bytes_on_disk"] = size
        return out

    def checkpoint(self) -> None:
        with self.lock:
            self.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")


def now_s() -> int:
    return int(time.time())

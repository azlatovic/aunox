"""Findings of the log anomaly detector (aunox-anomaly), shown next to the traffic of the host they belong to.

The detector sends each finding as one GELF message to the events port. Logs carry a source name, the graph
knows addresses, so every name has to be linked to one: by hand in Settings, or automatically.
"""

from __future__ import annotations

import ipaddress
import json
import time

from .gelf import field

SCHEMA = """CREATE TABLE IF NOT EXISTS findings (id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT, source TEXT, hint TEXT,
  type TEXT, severity TEXT, score REAL, text TEXT, sample TEXT, learning INTEGER, first INTEGER, last INTEGER,
  count INTEGER, dismissed INTEGER, ended INTEGER)"""
COLS = ("id", "key", "source", "hint", "type", "severity", "score", "text", "sample", "learning", "first", "last", "count", "dismissed", "ended")
TYPES = {"new_template", "new_template_for_source", "param_new_value", "error_spike", "volume_spike", "volume_drop"}
# kept in the same table, but not from the detector: a problem Zabbix reports, a regular contact to the Internet
PROBLEM, REGULAR = "zabbix", "regular"
OTHERS = (PROBLEM, REGULAR)
MAX_ROWS = 5000


def _ip(v) -> str:
    try:
        a = ipaddress.ip_address(str(v or "").strip())
    except ValueError:
        return ""
    return "" if a.is_loopback or a.is_unspecified else str(a)


def finding_from_message(msg: dict) -> dict | None:
    kind = str(field(msg, "anomaly_type", "") or "")
    if not kind or not field(msg, "anomaly_detector"):
        return None
    try:
        score = float(field(msg, "anomaly_score", 0) or 0)
    except (TypeError, ValueError):
        score = 0.0
    return {"type": kind[:40], "source": str(msg.get("host") or field(msg, "source") or "unknown").strip()[:120],
            "hint": _ip(field(msg, "source_ip")), "severity": str(field(msg, "severity", "") or "")[:20], "score": score,
            "text": str(msg.get("short_message") or msg.get("message") or "")[:600], "sample": str(field(msg, "sample_message", "") or "")[:500],
            "what": str(field(msg, "template", "") or "")[:300] + "|" + str(field(msg, "param_values", "") or "")[:200],
            "learning": str(field(msg, "anomaly_learning", "false")).lower() == "true",
            "version": str(field(msg, "detector_version", "") or "")[:20], "phase": str(field(msg, "phase", "") or "")[:20]}


class Findings:
    def __init__(self, store, settings, engine):
        self.store, self.s, self.engine = store, settings, engine
        store.db.execute(SCHEMA)
        self.rows: list[dict] = [dict(zip(COLS, r)) for r in store.db.execute(f"SELECT {', '.join(COLS)} FROM findings ORDER BY id")]
        self.hints = {r["source"].lower(): r["hint"] for r in sorted(self.rows, key=lambda r: r["last"])}   # source -> address its logs come from
        self._ips: dict[str, tuple[str, str]] = {}
        self._ips_ts = 0.0
        try:                       # servers whose logins aunox reads but whose address the log does not tell
            self.names: dict[str, int] = json.loads(store.meta_get("log_names", "{}") or "{}")
        except ValueError:
            self.names = {}
        self.open = {r["key"]: r for r in self.rows if not r["dismissed"] and not r["ended"]}
        try:
            self.state = json.loads(store.meta_get("detector", "{}") or "{}")
        except ValueError:
            self.state = {}

    def note_name(self, name: str, now: int) -> None:
        """Offer this log source in Objects -> Log sources, so that it can be linked to a host."""
        if name and now - self.names.get(name, 0) > 3600:
            self.names[name] = now
            self.names = {k: v for k, v in self.names.items() if v >= now - 30 * 86400}
            self.store.meta_set("log_names", json.dumps(self.names))

    def enabled(self) -> bool:
        return bool(self.s["detector"].get("enabled", True))

    def _save(self, r: dict) -> None:
        with self.store.lock:
            if r["id"] is None:
                r["id"] = self.store.db.execute(f"INSERT INTO findings ({', '.join(COLS[1:])}) VALUES ({', '.join('?' * (len(COLS) - 1))})",
                                                [r[c] for c in COLS[1:]]).lastrowid
            else:
                self.store.db.execute(f"UPDATE findings SET {', '.join(c + '=?' for c in COLS[1:])} WHERE id=?", [r[c] for c in COLS[1:]] + [r["id"]])

    def add(self, f: dict, now: int) -> None:
        if not self.enabled():
            return
        self.state["last"] = now
        if f["phase"]:
            self.state.update(version=f["version"], phase=f["phase"])
        self.store.meta_set("detector", json.dumps(self.state))
        if f["type"] == "volume_restored":           # the silent source is back: its finding is over
            r = self.open.pop(f"{f['source']}|volume_drop|", None)
            if r:
                r["ended"] = now
                self._save(r)
                self.engine.publish("finding", {})
            return
        if f["type"] not in TYPES:                    # heartbeat, alert_flood
            return
        self.hints[f["source"].lower()] = f["hint"]
        self._ips.clear()
        key = f"{f['source']}|{f['type']}|" + (f["what"] if not f["type"].startswith("volume") else "")
        r = self.open.get(key)
        if r is None:
            r = {"id": None, "key": key, "first": now, "count": 0, "dismissed": 0, "ended": 0}
            self.rows.append(r)
            self.open[key] = r
        r.update({k: f[k] for k in ("source", "type", "severity", "score", "text", "sample", "hint")})
        r.update(last=now, count=r["count"] + 1, learning=int(f["learning"]))
        self._save(r)
        ip, how = self.ip_of(r["source"])
        if ip and how in ("manual", "address") and self.s.is_internal(ip) and f["type"] != "volume_drop":   # it writes logs, so it exists
            h = self.engine.hosts.get(ip) or {}
            name = "" if h.get("name") or _ip(r["source"]) else r["source"]
            self.engine.touch_host(ip, now, "log", name, "log" if name else "")
        self.engine.publish("finding", {"ip": ip})

    def _put(self, key: str, now: int, count: bool = True, **values) -> tuple[dict, bool]:
        r = self.open.get(key)
        new = r is None
        if new:
            r = {"id": None, "key": key, "first": now, "count": 0, "dismissed": 0, "ended": 0, "learning": 0, "sample": "", "score": 1.0}
            self.rows.append(r)
            self.open[key] = r
        r.update(values, last=now, count=r["count"] + (1 if count or new else 0))
        self._save(r)
        return r, new

    def add_problem(self, p: dict, now: int) -> None:
        """A problem from Zabbix has begun, or is over."""
        key = f"{PROBLEM}|{p['id']}"
        if p["open"]:
            source = p["host"] or p["ip"] or "zabbix"
            if p["ip"]:
                self.hints.setdefault(source.lower(), p["ip"])
            self._ips.clear()
            self._put(key, now, count=False, source=source, hint=p["ip"], type=PROBLEM, severity=str(p["severity"]), text=p["text"])
        else:
            r = self.open.pop(key, None)
            if r is None:
                return
            r["ended"] = now
            self._save(r)
        self.engine.publish("finding", {})

    def add_regular(self, v: dict, now: int) -> None:
        key = f"{REGULAR}|{v['src']}|{v['dst']}|{v['port']}"
        where = v["dst"] if v["name"] == v["dst"] else f"{v['name']} ({v['dst']})"
        text = f"{where}, {v['port']}/{v['proto'].lower()}, every {round(v['every'] / 60)} min, about {max(1, round(v['size'] / 1000))} KB"
        _, new = self._put(key, v["last"], count=False, source=v["src"], hint="", type=REGULAR, severity="", text=text)
        if new:
            self.store.add_event(now, "new_behaviour", v["src"], v["dst"], "Regular contact: " + text)
            self.engine.publish("finding", {"ip": v["src"]})

    def end_regular(self, k: tuple, now: int) -> None:
        r = self.open.pop(f"{REGULAR}|{k[0]}|{k[1]}|{k[2]}", None)
        if r:
            r["dismissed"] = now
            self._save(r)
            self.engine.publish("finding", {"ip": k[0]})

    # ---- which host a log source is --------------------------------------
    def ip_of(self, source: str) -> tuple[str, str]:
        """(address, how): manual, address (what the logs come from), name (one host has that name), or nothing."""
        if time.monotonic() - self._ips_ts > 5:          # names change slowly, the graph asks for every row
            self._ips, self._ips_ts = {}, time.monotonic()
        if source not in self._ips:
            self._ips[source] = self._find_ip(source)
        return self._ips[source]

    def _find_ip(self, source: str) -> tuple[str, str]:
        hint = self.hints.get(source.lower(), "")
        manual = (self.s.data.get("log_sources") or {}).get(source.lower())
        if manual:
            return manual, "manual"
        if _ip(source):
            return _ip(source), "address"
        if hint:                                       # the detector sends it only when no other source shares it
            return hint, "address"
        short = source.lower().split(".")[0]
        names = {ip: str(n) for ip, n in (self.s["hosts"] or {}).items()}
        for ip, h in list(self.engine.hosts.items()):
            if h["name"] and h["name_src"] != "vpn":
                names.setdefault(ip, h["name"])
        found = [ip for ip, n in names.items() if n.lower().split(".")[0] == short and self.s.is_internal(ip)]
        return (found[0], "name") if len(found) == 1 else ("", "")

    def _shown(self, r: dict) -> bool:
        """Switching the detector off hides what came from it, nothing else."""
        return r["type"] in OTHERS or self.enabled()

    def _view(self, r: dict) -> dict:
        ip, how = self.ip_of(r["source"])
        name = self.engine.name_of(ip) if ip else ""
        return {**{k: r[k] for k in COLS if k not in ("key", "hint")}, "ip": ip, "how": how,
                "name": r["source"] if name in ("", ip) else name}          # the name in Zabbix or in the log is better than an address

    def marked(self, since: int) -> list[dict]:
        """Worth a mark on the graph: strong enough, not from the learning days, not dismissed or over. What does not
        come from the detector stays until it is over: a problem Zabbix solves, a contact that stops for a day."""
        low = float(self.s["detector"].get("min_score", 0.7))
        rows = [r for r in self.rows if not (r["dismissed"] or r["ended"] or r["learning"]) and r["score"] >= low and self._shown(r)
                and (r["last"] >= since or r["type"] in OTHERS)]
        return [self._view(r) for r in sorted(rows, key=lambda r: -r["last"])]

    def for_host(self, ip: str, limit: int = 30) -> list[dict]:
        out: list[dict] = []
        for r in sorted((r for r in self.rows if self._shown(r)), key=lambda r: (bool(r["dismissed"] or r["ended"]), -r["last"])):
            if self.ip_of(r["source"])[0] == ip:
                out.append(self._view(r))
                if len(out) >= limit:
                    break
        return out

    def dismiss(self, now: int, fid: int | None = None, ip: str = "") -> int:
        n = 0
        for r in self.rows:
            # a problem from Zabbix goes only when it is over, or is dismissed by itself
            if not r["dismissed"] and (r["id"] == fid or (ip and r["type"] != PROBLEM and self.ip_of(r["source"])[0] == ip)):
                r["dismissed"] = now
                if r["type"] == REGULAR:
                    _, src, dst, port = r["key"].split("|")
                    self.engine.regular.mark((src, dst, int(port)), True)
                if self.open.get(r["key"]) is r:
                    del self.open[r["key"]]
                self._save(r)
                n += 1
        return n

    def prune(self, now: int) -> None:
        cut = now - int(self.s["detector"].get("keep_days", 7)) * 86400
        for r in [r for r in self.open.values() if r["type"] == REGULAR and r["last"] < now - 86400]:      # it has stopped
            r["ended"] = now
            del self.open[r["key"]]
            self._save(r)
        far = now - 90 * 86400                                                                             # open problems stay
        old = {r["id"] for r in self.rows if r["last"] < (far if r["type"] == PROBLEM and not r["ended"] and not r["dismissed"] else cut)} | {r["id"] for r in sorted(self.rows, key=lambda r: -r["last"])[MAX_ROWS:]}
        if old:
            self.rows = [r for r in self.rows if r["id"] not in old]
            self.open = {k: r for k, r in self.open.items() if r["id"] not in old}
            with self.store.lock:
                self.store.db.executemany("DELETE FROM findings WHERE id=?", [(i,) for i in old])

    def status(self) -> dict:
        """For Settings: is the detector alive, and which host each log source is taken for."""
        src: dict[str, dict] = {}
        for r in self.rows:
            if r["type"] == REGULAR or (r["type"] == PROBLEM and self.ip_of(r["source"])[0]):
                continue                                     # no log sources; a problem without a host can be linked here
            x = src.setdefault(r["source"], {"source": r["source"], "count": 0, "last": 0})
            x["count"] += 1
            x["last"] = max(x["last"], r["last"])
        for name, last in self.names.items():
            x = src.setdefault(name, {"source": name, "count": 0, "last": 0})
            x["last"] = max(x["last"], last)
        links = self.s.data.get("log_sources") or {}
        have = {k.lower() for k in src}
        for k in links:
            if k not in have:
                src[k] = {"source": k, "count": 0, "last": 0}
        out = []
        for x in src.values():
            if x["source"] == "ALL_SOURCES":
                continue
            ip, how = self.ip_of(x["source"])
            out.append({**x, "ip": ip, "how": how, "name": self.engine.name_of(ip) if ip else ""})
        return {"enabled": self.enabled(), "last": self.state.get("last", 0), "version": self.state.get("version", ""), "phase": self.state.get("phase", ""),
                "now": int(time.time()), "sources": sorted(out, key=lambda x: (bool(x["ip"]), x["source"].lower()))}

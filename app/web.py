"""Logins through forms of web applications, and searches for pages that do not exist, read from the log of IIS.

IIS writes the address of the visitor, the page and the answer, never the name that was typed in. What can be seen:

- A page that answers 401 or 403 to a wrong password says so clearly: these are failed logins like all others.
- A page that always answers 200 shows its error as text. Then only the number of attempts says something.
- One address asking for many different pages that are not there is looking for a way in.

Which pages take logins is a list in Settings; aunox proposes what it sees. A page counts as clear once it has answered 401.
"""

from __future__ import annotations

import ipaddress
import json
import re
from collections import defaultdict, deque

from .gelf import field
from .parse import Event, _at, _ip

LINE = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) (\S+) ([A-Z]+) (\S+) \S+ \d+ (\S+) (\S+) \S+ \S+ (\d{3}) \d+ \d+(?: |$)")
# looked for by every browser, or missing because somebody forgot a picture: says nothing
ORDINARY = re.compile(r"\.(png|jpe?g|gif|svg|ico|webp|avif|css|js|mjs|map|woff2?|ttf|eot|mp4|webm|pdf)$|^/(robots\.txt|sitemap[^/]*\.xml|ads\.txt|apple-app-site-association|\.well-known/)", re.I)
CRAWLERS = (".googlebot.com", ".google.com", ".search.msn.com", ".applebot.apple.com", ".yandex.com", ".duckduckgo.com")
RULES = ("web_logins", "web_scan")


def request(msg: dict) -> tuple | None:
    """(time, server, method, path, visitor, status) of one line, or nothing."""
    if str(field(msg, "filebeat_aunox_app", "") or "") != "iis":
        return None
    m = LINE.match(str(msg.get("message") or msg.get("short_message") or "").strip())
    if not m or not _ip(m[6]) or ipaddress.ip_address(_ip(m[6])).is_loopback:
        return None
    return _at(m[1]), _ip(m[2]), m[3], m[4][:200], _ip(m[6]), int(m[7])


class Web:
    def __init__(self, engine):
        self.engine, self.s, self.store = engine, engine.s, engine.store
        self.hits: deque = deque(maxlen=100000)          # (arrived, time, visitor, server, rule, path, number)
        self.number = 0
        self.counted: dict[tuple, int] = {}              # (visitor, rule) -> number of the last line in its alarm
        self.seen: dict[str, int] = {}                   # pages that look like logins and are not in the list
        self.dirty: set[str] = set()                     # visitors with something new
        try:
            self.clear = set(json.loads(self.store.meta_get("web_clear", "[]") or "[]"))
        except (ValueError, TypeError):
            self.clear = set()

    def is_login(self, path: str) -> bool:
        path = path.lower()
        return any(path.startswith(p[:-1]) if p.endswith("*") else path == p for p in (str(x).lower() for x in self.s["web"]["login_paths"] or []))

    def add(self, msg: dict, now: int) -> bool:
        """True if the message was a line of IIS that belongs here."""
        r = request(msg)
        if r is None:
            return False
        at, server, method, path, src, status = r
        if now - (at or now) > 3600:
            return True
        key = path.lower()
        if method == "POST" and self.is_login(path):
            if status in (401, 403):
                if key not in self.clear and len(self.clear) < 1000:
                    self.clear.add(key)
                    self.store.meta_set("web_clear", json.dumps(sorted(self.clear)))
                self._login(msg, r, False, now)
            elif key in self.clear:
                if status < 400:
                    self._login(msg, r, True, now)
            elif status < 400:
                self._hit(now, at, src, server, "web_logins", path)
        elif status == 404:
            if not ORDINARY.search(path):
                self._hit(now, at, src, server, "web_scan", key)
        elif method == "POST" and (key in self.seen or len(self.seen) < 500):
            self.seen[key] = self.seen.get(key, 0) + 1
        return True

    def _login(self, msg: dict, r: tuple, ok: bool, now: int) -> None:
        at, server, _, path, src, _ = r
        self.engine.hear("iis", now)
        self.engine.add_event(Event(kind="login", src=src, target=server or _ip(field(msg, "aunox_from")), ok=ok, method="web", name=str(msg.get("host") or "")[:64],
                                    extra={"system": "webform", "reason": path[:80], "at": at}), now)

    def _hit(self, now: int, at: int, src: str, server: str, rule: str, path: str) -> None:
        self.engine.hear("iis", now)
        self.number += 1
        self.hits.append((now, at or now, src, server, rule, path, self.number))
        self.dirty.add(src)

    def run(self, now: int, ignore: set) -> None:
        det = self.s["detection"]
        longest = max(det[r]["window_s"] for r in RULES)
        while self.hits and self.hits[0][0] < now - longest - 120:
            self.hits.popleft()
        if not self.dirty:
            return
        by: dict[tuple, list] = defaultdict(list)
        for h in self.hits:
            if h[2] in self.dirty and h[2] not in ignore:
                by[(h[2], h[4])].append(h)
        self.dirty.clear()
        for (src, rule), hs in by.items():
            last = max(h[1] for h in hs)                 # lines come in bundles: what counts is when it happened
            w = [h for h in hs if h[1] >= last - det[rule]["window_s"]]
            paths = list(dict.fromkeys(h[5] for h in w))
            if (len(w) < det[rule]["count"]) if rule == "web_logins" else (len(paths) < det[rule]["pages"] or self._crawler(src)):
                continue
            fresh = [h for h in w if h[6] > self.counted.get((src, rule), 0)]
            if fresh:
                self.counted[(src, rule)] = max(h[6] for h in fresh)
                self.engine._evidence(rule, src, now, [(h[1], h[3] or "?", 1, {}) for h in fresh], {"paths": paths[:8]}, late=True)
        if len(self.counted) > 5000:
            self.counted = {k: n for k, n in self.counted.items() if self.hits and n >= self.hits[0][6]}

    def _crawler(self, src: str) -> bool:
        """A search engine that still knows pages of long ago."""
        rd = self.engine.rdns
        if rd is None or self.s.is_internal(src):
            return False
        rd.want(src, 1e16)
        return ("." + rd.name(src).lower().rstrip(".")).endswith(CRAWLERS)

    def proposals(self) -> list[dict]:
        return [{"path": p, "count": n} for p, n in sorted(self.seen.items(), key=lambda x: -x[1]) if not self.is_login(p)][:12]

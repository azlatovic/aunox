"""Alarms sent to other systems: Graylog (GELF) and a webhook (JSON POST). Both are off until switched on.

An alarm is sent once when it opens and once more each time its level rises. It waits in the database until the
receiver has it: over GELF HTTP that means the answer 202. What fails is tried again for a day, also after a restart.
Sending runs in its own thread, so a slow or missing receiver never delays the detection.
"""

from __future__ import annotations

import json
import logging
import socket
import threading
import time
import urllib.error
import urllib.request
from urllib.parse import quote
import uuid
from datetime import datetime, timezone

from . import __version__, mitre
from .m365 import is_node
from .packs import KEY_HEADER

log = logging.getLogger("aunox.outputs")
LEVELS = {1: "reconnaissance", 2: "attempt", 3: "confirmed", 4: "serious"}
SYSLOG = {1: 5, 2: 4, 3: 3, 4: 2}          # GELF level: notice, warning, error, critical
WHY = {"guessed": "a successful login followed repeated failed ones",
       "guessed_mfa": "the right password followed repeated wrong ones, the second factor stopped it",
       "scan_login": "the same source scanned and tried passwords"}
PER_MINUTE = 30                            # a storm of alarms leaves the outbox at this speed
KEEP = 24 * 3600                           # an alarm that cannot be delivered is tried this long
STATUS_EVERY = 300
OUTPUTS = ("graylog", "webhook")


class NoRedirect(urllib.request.HTTPRedirectHandler):       # neither the key nor an alarm goes to another address
    def redirect_request(self, *args, **kwargs):
        return None


class NotDelivered(Exception):
    pass


class Outputs:
    """status: a function that says how aunox is doing, for the message every five minutes."""

    def __init__(self, settings, store, status=None, retry_s: float = 5):
        self.s = settings
        self.store = store
        self.status = status
        self.retry_s = retry_s
        self.state = {k: {"sent": 0, "last": 0, "error": "", "dropped": 0, "waiting": 0} for k in OUTPUTS}
        self._next = dict.fromkeys(OUTPUTS, 0.0)            # not before (monotonic)
        self._fails = dict.fromkeys(OUTPUTS, 0)
        self._minute: dict[str, list] = {k: [0, 0] for k in OUTPUTS}
        self._accounts: dict[tuple, tuple] = {}
        self._status_at = 0.0
        self._wake = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        """Called at start and whenever there is something to send; what waited over a restart goes out too."""
        if self._thread is None and any(self.s["outputs"][o]["enabled"] for o in OUTPUTS):
            self._thread = threading.Thread(target=self._run, name="outputs", daemon=True)
            self._thread.start()
        self._wake.set()

    def retry_now(self) -> None:
        """The settings changed: do not wait for the next turn."""
        self._next = dict.fromkeys(OUTPUTS, 0.0)
        self._fails = dict.fromkeys(OUTPUTS, 0)
        self._status_at = 0.0
        self.start()

    def view(self) -> dict:
        return {o: {**self.state[o], "waiting": self.store.outbox_waiting(o)} for o in OUTPUTS}

    def alarm(self, a: dict, level: int, title: str, name_of, now: int, target_site: str = "", tenants: list | None = None) -> bool:
        """Queue the alarm where it is wanted; True if anything changed in a["detail"]."""
        changed = False
        for out in OUTPUTS:
            cfg = self.s["outputs"][out]
            sent = a["detail"].setdefault("sent", {}) if cfg["enabled"] else {}
            # a scan by one of our own hosts always goes to Graylog, though scans are the lowest level
            wanted = level >= int(cfg["min_level"]) or (out == "graylog" and a["rule"].endswith("_scan") and self.s.is_internal(a["src"]))
            if not cfg["enabled"] or not wanted or level <= int(sent.get(out, 0)):
                continue
            aid = a["detail"].setdefault("alarm_id", uuid.uuid4().hex)
            key = (out, a["detail"]["account_key"]) if a["rule"] == "account_attack" else None
            if key:                     # many addresses, one attack, one message
                was, ts, first = self._accounts.get(key, (0, 0, aid))
                if level <= was and now - ts < 86400:
                    sent[out] = level
                    changed = True
                    continue
                aid = first if now - ts < 86400 else aid
                self._accounts[key] = (level, now, aid)
            event = "raised" if sent.get(out) or a["detail"].get("raised") else "opened"
            sent[out] = level
            changed = True
            self.put(out, self.message(a, level, title, name_of, event, now, target_site, tenants or [], aid))
        return changed

    def message(self, a: dict, level: int, title: str, name_of, event: str, now: int, target_site: str = "", tenants=(), alarm_id: str = "") -> dict:
        def full(ip):
            n = name_of(ip)
            return n if n == ip or is_node(ip) else f"{n} ({ip})"
        targets = sorted((t for t in a["targets"] if t != "?"), key=lambda t: -a["targets"][t])
        d, site, url = a["detail"], self.s["site"].get("name", ""), self.s["outputs"]["graylog"].get("url", "")
        if a["rule"] == "account_attack":
            text = f"{LEVELS[level].capitalize()}: Account {d['account']} attacked from {d['sources']} addresses, last {full(a['src'])}"
        else:
            text = f"{LEVELS[level].capitalize()}: {title} from {full(a['src'])}"
        names = [full(t) for t in targets] + d.get("target_names", [])
        if names:
            text += f" against {', '.join(names[:3])}" + (f" and {len(names) - 3} more" if len(names) > 3 else "")
        if target_site:
            text += f" [{target_site}]"
        if d.get("why"):
            text += f" - {WHY.get(d['why'], d['why'])}"
        return {"product": "Aurum NOX", "site": site, "event": event, "level": level, "level_name": LEVELS[level], "rule": a["rule"],
                "mitre": mitre.ids(a["rule"], self.s.is_internal(a["src"]), d.get("why", "")),
                "text": f"[Aurum NOX{' ' + site if site else ''}] {text}", "source_ip": a["src"], "source_name": name_of(a["src"]),
                "inside": self.s.is_internal(a["src"]), "link": f"{url}/host/{quote(a['src'])}" if url else "",
                "targets": [name_of(t) if is_node(t) else t for t in targets[:20]], "target_names": d.get("target_names", []), "target_site": target_site, "target_count": len(targets), "attempts": a["count"], "users": d.get("users", [])[:20],
                "ports": d.get("ports", [])[:20], "started": a["start"], "time": now,
                "alarm_id": alarm_id, "last_attempt": max(d.get("event_last") or 0, a.get("seen") or 0) or a["last"],
                "tenant": ", ".join(t[1] for t in tenants), "tenant_id": ", ".join(t[0] for t in tenants)}

    def put(self, out: str, msg: dict) -> None:
        self.store.outbox_put(out, msg["time"], json.dumps(msg, ensure_ascii=False))
        self.start()

    def test(self, out: str) -> None:
        """Send a test message now; raises if it cannot be sent."""
        now, site = int(time.time()), self.s["site"].get("name", "")
        self.send(out, {"product": "Aurum NOX", "site": site, "event": "test", "level": 0, "level_name": "test", "rule": "test", "mitre": [],
                        "text": f"[Aurum NOX{' ' + site if site else ''}] Test message", "source_ip": "", "source_name": "", "targets": [], "target_names": [], "target_site": "", "inside": False, "link": "",
                        "target_count": 0, "attempts": 0, "users": [], "ports": [], "started": now, "time": now,
                        "alarm_id": uuid.uuid4().hex, "last_attempt": now, "tenant": "", "tenant_id": ""})
        self.retry_now()            # the way is clear: whatever waits goes out as well

    def _run(self) -> None:
        while True:
            self._wake.wait(self._pause())
            self._wake.clear()
            for out in OUTPUTS:
                try:
                    self._deliver(out)
                except Exception:       # the thread must outlive anything
                    log.exception("outputs")
                    self._next[out] = time.monotonic() + 30
            self._say_status()

    def _pause(self) -> float:
        now = time.monotonic()
        waits = [self._status_at + STATUS_EVERY - now] if self._status_at else [0.5]
        waits += [self._next[o] - now for o in OUTPUTS if self._next[o] > now]
        return max(0.02, min(waits))

    def _deliver(self, out: str) -> None:
        st = self.state[out]
        if not self.s["outputs"][out]["enabled"]:          # switched off: nothing is kept for later
            self.store.outbox_drop(out)
            st["error"] = ""
            return
        st["dropped"] += self.store.outbox_drop(out, int(time.time()) - KEEP)
        while time.monotonic() >= self._next[out]:
            row = self.store.outbox_next(out)
            if not row:
                return
            m = self._minute[out]
            if m[0] != int(time.monotonic() // 60):
                m[0], m[1] = int(time.monotonic() // 60), 0
            if m[1] >= PER_MINUTE:
                self._next[out] = (m[0] + 1) * 60
                return
            m[1] += 1
            try:
                self.send(out, json.loads(row[2]))
            except Exception:                               # a receiver's trouble stays here; the alarm stays in the outbox
                self._fails[out] += 1
                self._next[out] = time.monotonic() + min(300, self.retry_s * 2 ** min(self._fails[out] - 1, 10))
                if self._fails[out] in (1, 5):
                    log.warning("%s: alarm not delivered, will be tried again: %s", out, st["error"])
                return
            self._fails[out] = 0
            self.store.outbox_done(row[0])

    def _say_status(self) -> None:
        """Every five minutes, so that Graylog notices when aunox has stopped. An old one is worth nothing: no second try."""
        cfg = self.s["outputs"]["graylog"]
        if not self.status or time.monotonic() < self._status_at + STATUS_EVERY and self._status_at:
            return
        self._status_at = time.monotonic()
        if not cfg["enabled"]:
            return
        try:
            x, site = self.status(), self.s["site"].get("name", "")
            gelf = self._base(f"[Aurum NOX{' ' + site if site else ''}] {x.pop('text')}", int(time.time()), 6 if x["state"] == "ok" else 3, "status")
            gelf["_aunox_version"] = __version__
            gelf.update({"_aunox_" + k: v for k, v in x.items()})
            self._gelf(cfg, gelf)
            if not self.store.outbox_waiting("graylog"):
                self.state["graylog"]["error"] = ""
        except Exception as e:
            self._note(self.state["graylog"], e)

    @staticmethod
    def _note(st: dict, e: Exception) -> None:
        st["error"] = f"HTTP {e.code}" if isinstance(e, urllib.error.HTTPError) else \
            str(getattr(e, "reason", "") or e or type(e).__name__)[:200]          # never the URL or the key: they are secrets

    def send(self, out: str, msg: dict) -> None:
        st = self.state[out]
        try:
            (self._graylog if out == "graylog" else self._webhook)(self.s["outputs"][out], msg)
        except Exception as e:
            self._note(st, e)
            raise
        st.update(error="", last=int(time.time()), sent=st["sent"] + 1)

    @staticmethod
    def _base(text: str, ts: int, level: int, kind: str) -> dict:
        return {"version": "1.1", "host": "aunox", "short_message": text, "timestamp": ts, "level": level,
                "_log_source": "aunox", "_aunox_type": kind}

    def _graylog(self, cfg: dict, m: dict) -> None:
        gelf = self._base(m["text"], m["time"], SYSLOG.get(m["level"], 6), "alarm")
        for k in ("level", "target_count", "attempts"):             # numbers, always
            gelf["_aunox_" + k] = int(m[k])
        for k in ("event", "level_name", "rule", "site", "target_site", "source_ip", "source_name", "alarm_id", "link"):
            if m.get(k, "") != "":
                gelf["_aunox_" + k] = str(m[k])
        gelf["_aunox_inside"] = "yes" if m.get("inside") else "no"
        for k in ("mitre", "targets", "target_names", "users", "ports"):
            if m[k]:
                gelf["_aunox_" + k] = ", ".join(str(x) for x in m[k])
        # the names cloudlogs2gelf uses, so that one search finds both
        for k, v in (("src_ip", m["source_ip"]), ("user", ", ".join(m["users"])), ("tenant", m["tenant"]), ("tenant_id", m["tenant_id"]),
                     ("event_time", datetime.fromtimestamp(m["last_attempt"], timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))):
            if v:
                gelf["_" + k] = v
        self._gelf(cfg, gelf)

    @staticmethod
    def _gelf(cfg: dict, gelf: dict) -> None:
        data = json.dumps(gelf, ensure_ascii=False).encode()
        host, port = cfg["host"], int(cfg["port"])
        if cfg["protocol"] == "http":
            req = urllib.request.Request(f"http://{'[' + host + ']' if ':' in host else host}:{port}/gelf", data=data, method="POST",
                                         headers={"Content-Type": "application/json", "User-Agent": "aunox"})
            if cfg.get("key"):
                req.add_header(KEY_HEADER, cfg["key"])
            with urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect).open(req, timeout=8) as r:
                if r.status != 202:
                    raise NotDelivered(f"HTTP {r.status}, expected 202")
        elif cfg["protocol"] == "tcp":
            with socket.create_connection((host, port), timeout=5) as c:
                c.sendall(data + b"\0")
        else:
            info = socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)[0]
            with socket.socket(info[0], socket.SOCK_DGRAM) as c:
                c.sendto(data, info[4])

    @staticmethod
    def _webhook(cfg: dict, m: dict) -> None:
        req = urllib.request.Request(cfg["url"], data=json.dumps(m, ensure_ascii=False).encode(), method="POST",
                                     headers={"Content-Type": "application/json", "User-Agent": "aunox"})
        with urllib.request.build_opener(NoRedirect).open(req, timeout=8):
            pass

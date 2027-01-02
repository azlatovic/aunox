"""In-memory live state, detection rules and the views the UI asks for."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import time
from collections import defaultdict, deque

from .baseline import INTERNET as BASE_INET, Baseline
from . import mitre
from .findings import PROBLEM, Findings
from .config import Settings
from .parse import useful_name, Event, Flow
from .m365 import M365, PORT as SIGN_INS, is_node
from .regular import Regular
from .related import Related
from .store import INTERNET_OTHER, Store
from .web import RULES as WEB_RULES, Web

RULE_TITLES = {
    "failed_logins": "Failed logins",
    "password_spraying": "Password spraying",
    "account_attack": "Account attacked from many addresses",
    "vertical_scan": "Vertical port scan",
    "horizontal_scan": "Horizontal scan",
    "web_logins": "Many logins sent to a web form",
    "web_scan": "Search for pages that do not exist",
}

# How much an alarm weighs: 1 reconnaissance, 2 attempt to get in, 3 confirmed attack (reserved for bans and
# application logs), 4 serious. Levels 3 and 4 stay until someone dismisses them.
RULE_LEVEL = {"vertical_scan": 1, "horizontal_scan": 1, "failed_logins": 2, "password_spraying": 2, "account_attack": 2, "web_logins": 2, "web_scan": 1}
PROTO = {"6": "TCP", "17": "UDP", "1": "ICMP"}      # exporters that send the number instead of the name
SCAN_RULES = ("vertical_scan", "horizontal_scan")
LOGIN_RULES = ("failed_logins", "password_spraying", "account_attack")


def alarm_level(a: dict) -> int:
    return max(int(a["detail"].get("level", 0)), RULE_LEVEL.get(a["rule"], 2))


NAME_RANK = {"config": 4, "dhcp": 3, "log": 2, "vpn": 1, "": 0, None: 0}


# MAC address prefixes that virtualisation platforms give their virtual machines
VM_MAC = {"bc:24:11": "Proxmox", "00:50:56": "VMware", "00:0c:29": "VMware", "00:05:69": "VMware", "00:1c:14": "VMware",
          "00:15:5d": "Hyper-V", "52:54:00": "KVM", "00:16:3e": "Xen", "08:00:27": "VirtualBox", "00:1c:42": "Parallels"}


def vm_platform(mac: str) -> str:
    return VM_MAC.get((mac or "").lower().replace("-", ":")[:8], "")


class Feed:
    """Message counters for one input (events or flows), per sender."""

    def __init__(self, name: str):
        self.name = name
        self.total = 0
        self.errors = 0
        self.last = 0
        self.per_min: dict[int, int] = defaultdict(int)
        self.senders: dict[str, dict] = {}

    def hit(self, sender: str, now: int, n: int = 1) -> None:
        self.total += n
        self.last = now
        self.per_min[now // 60] += n
        s = self.senders.setdefault(sender, {"count": 0, "last": 0})
        s["count"] += n
        s["last"] = now

    def rate(self, now: int) -> int:
        """Messages in the last full minute."""
        m = now // 60
        for k in [k for k in self.per_min if k < m - 5]:
            del self.per_min[k]
        return self.per_min.get(m - 1, 0)

    def view(self, now: int) -> dict:
        return {"total": self.total, "per_minute": self.rate(now), "last": self.last, "errors": self.errors,
                "senders": [{"ip": k, **v} for k, v in sorted(self.senders.items())]}


class Engine:
    def __init__(self, settings: Settings, store: Store):
        self.s = settings
        self.store = store
        self.hosts: dict[str, dict] = {h["ip"]: h for h in store.load_hosts()}
        self.dirty: set[str] = set()
        now = int(time.time())
        self.live_ts = now - now % 60
        self.live: dict[tuple, list[int]] = defaultdict(lambda: [0, 0])
        self.live_last: dict[tuple, int] = {}
        self.live_probe: dict[tuple, int] = defaultdict(int)
        self.live_exp: dict[tuple, dict] = defaultdict(dict)
        self.exp_pairs: dict[str, dict] = {}  # exporter -> {(a, b): flows}, slowly forgotten
        self._vms: tuple[int, dict] = (-1, {})
        self.baseline = Baseline(store.db, settings, store.meta_get, store.meta_set, now)
        # routers: NetFlow exporters, and which exporter reports traffic between which two groups
        self.exporters: dict[str, dict] = {}
        self.paths: dict[tuple, dict] = {}
        self.related = Related()
        self._router_site: dict[str, str] = {}
        try:
            saved = json.loads(store.meta_get("routing", "{}") or "{}")
            self.related.load(saved.get("related"))
            self.exporters = saved.get("exporters", {})
            self.paths = {tuple(k.split("|", 1)): v for k, v in saved.get("paths", {}).items()}
        except (ValueError, AttributeError):
            pass
        self.feeds = {"events": Feed("events"), "flows": Feed("flows")}
        try:                             # optional sources: when each was last heard (m365, zabbix, mssql, iis, postgresql)
            self.heard: dict[str, int] = {str(k): int(v) for k, v in json.loads(store.meta_get("heard", "{}") or "{}").items()}
        except (ValueError, AttributeError, TypeError):
            self.heard = {}
        self.fails: deque = deque()      # (ts, src, target, user, method)
        self.acct_fails: deque = deque(maxlen=50000)     # the same by account, over a longer time
        self.probes: deque = deque()     # (ts, src, dst, port, flows)
        self.alarms: dict[tuple, dict] = {}
        self.recent_alarms: list[dict] = []
        for a in store.load_alarms(now - 24 * 3600):
            (self.alarms.__setitem__((a["rule"], a["src"]), a) if a["active"] else self.recent_alarms.append(a))
        self.dismiss_obsolete(now)
        self.listeners: set[asyncio.Queue] = set()
        self.started = now
        self.installed = int(store.meta_get("installed", "0")) or now
        if not store.meta_get("installed"):
            store.meta_set("installed", str(now))
        self.engine_name = "python"
        self.services = None        # set by main: addresses of the services named in Settings
        self.findings = Findings(store, settings, self)
        self.regular = Regular(store, settings, self, now)
        self._last_regular = now
        self.m365 = M365(self)
        self.web = Web(self)
        self.outputs = None         # set by main: alarms sent to Graylog or a webhook
        self.rdns = None            # set by main: background reverse DNS
        self._last_rules = 0
        self._rules_ok = 0             # last time they ran to the end
        self._last_persist = now
        self._last_prune = 0
        self.forget_scanned(now)
        store.add_event(now, "restart", "", "", "aunox started", {"version": _version()})

    def forget_scanned(self, now: int) -> None:
        """Once, after the update to 0.11.3: before, a refused connection or a lone ACK made a host, so a scan filled the
        graph and "Unusual" with addresses where nobody is. What first turned up during a scan, between the scanner and
        the scanned network, in at most five connections, is forgotten - not confirmed: if it was real it comes back."""
        if self.store.meta_get("forgot_scanned", ""):
            return
        self.store.meta_set("forgot_scanned", str(now))
        rows = hosts = 0
        for a in self.store.load_alarms(now - 30 * 86400):
            if a["rule"] not in SCAN_RULES or not self.s.is_internal(a["src"]):
                continue
            src, t0, t1 = a["src"], a["start"] - 120, a["last"] + 120
            nets = {self.gid(t) for t in a["targets"] if self.s.is_internal(t)}
            for k, r in list(self.baseline.rows.items()):
                other = k[1] if k[0] == src else k[0] if k[1] == src else ""
                if other and not r[5] and r[2] == 1 and r[4] <= 5 and t0 <= r[0] <= t1 and self.s.is_internal(other) and self.gid(other) in nets:
                    self.baseline.forget(k)
                    rows += 1
            talks = {ip for k in self.baseline.rows for ip in k[:2]}
            for ip, h in list(self.hosts.items()):
                if ip != src and h["first_via"] == "NetFlow" and not h["mac"] and not h["name"] and t0 <= h["first_seen"] <= t1 \
                        and ip not in talks and ip not in (self.s["hosts"] or {}) and self.gid(ip) in nets:
                    del self.hosts[ip]
                    self.store.delete_host(ip)
                    hosts += 1
        if rows or hosts:
            self.store.add_event(now, "cleanup", "", "", f"Forgot {hosts} addresses and {rows} new behaviours left over from scans", {})

    # ---- notifications --------------------------------------------------
    def publish(self, kind: str, data: dict) -> None:
        msg = {"type": kind, **data}
        for q in list(self.listeners):
            try:
                q.put_nowait(msg)
            except asyncio.QueueFull:
                pass

    # ---- hosts ----------------------------------------------------------
    def touch_host(self, ip: str, now: int, via: str, name: str = "", name_src: str = "", mac: str = "") -> dict:
        h = self.hosts.get(ip)
        fixed = (self.s["hosts"] or {}).get(ip)
        if h is None:
            h = {"ip": ip, "name": "", "name_src": "", "mac": "", "first_seen": now, "first_via": via, "last_seen": now}
            self.hosts[ip] = h
            if self.s.is_internal(ip):
                self.publish("host", {"ip": ip, "via": via})
        elif h["first_via"] == "alarm" and via != "alarm":     # so far only a target of a scan, now it really showed up
            h["first_via"], h["first_seen"] = via, now
        h["last_seen"] = now
        if fixed:
            name, name_src = str(fixed), "config"
        if name and NAME_RANK.get(name_src, 0) >= NAME_RANK.get(h["name_src"], 0) and name != h["name"]:
            h["name"], h["name_src"] = name[:64], name_src
        if mac:
            h["mac"] = mac
        self.dirty.add(ip)
        return h

    def exists(self, ip: str) -> bool:
        """Seen in answered traffic, a lease or a login, or named by hand; not merely the target of a scan."""
        h = self.hosts.get(ip)
        return bool(ip in (self.s["hosts"] or {}) or (h and (h["first_via"] != "alarm" or h["mac"])))

    def name_of(self, ip: str) -> str:
        if ip == INTERNET_OTHER:
            return "Internet (other)"
        if is_node(ip):
            return self.m365.name(ip)
        fixed = (self.s["hosts"] or {}).get(ip)
        if fixed:
            return str(fixed)
        h = self.hosts.get(ip)
        known = (h and useful_name(h["name"] or "")) or ""
        svc = self.services.names(ip) if self.services else []
        if svc and not (known and self.s.is_internal(ip)):
            return svc[0] + (f" +{len(svc) - 1}" if len(svc) > 1 else "")
        return known or self.m365.office_name(ip) or ip     # names learned before 0.3.13 may be "wlan0"

    # ---- input ----------------------------------------------------------
    def add_flow(self, f: Flow, now: int) -> None:
        if now >= self.live_ts + 60:
            self.roll(now)
        if self.related.learn(f, now):      # its first data connections may have come before this and raised an alarm
            self.dismiss(now, self.only_related)
        if f.probes:
            self.probes.append((now, f.src, f.dst, f.port, f.probes, PROTO.get(f.proto, f.proto)))
        # attempts nobody answered (discovery sweeps, scans, blocked traffic) are kept for the scan rules
        # only: they do not make hosts or lines, or a sweep would draw every address of a network
        if f.probes >= f.flows and not self.s["flows"].get("show_attempts", False):
            if self.s.is_internal(f.src) or f.src in self.hosts:
                self.touch_host(f.src, now, "NetFlow")
            return
        f = self.related.fold(f)
        key = (f.src, f.dst, f.port, f.proto)
        if f.weak and f.probes + f.weak >= f.flows and not self.s["flows"].get("show_attempts", False):
            # resets, lone ACKs and one-way packets go on only between those who are known to talk: a scanner gets
            # them from a firewall for addresses where nobody is
            if f.proto in ("TCP", "6"):
                if key not in self.live and self.baseline.key(f.src, f.dst, f.port) not in self.baseline.rows:
                    return
            elif self.s.is_internal(f.dst) and not self.exists(f.dst):
                if self.s.is_internal(f.src):
                    self.touch_host(f.src, now, "NetFlow")
                return
        # the same connection reported by two devices (a hypervisor and the router behind it) is counted once:
        # per minute, the device that saw most of it wins
        per = self.live_exp[key]
        e = per.setdefault(f.exp, [0, 0])
        e[0] += f.flows
        e[1] += f.bytes
        v = self.live[key]
        v[0] = max(x[0] for x in per.values())
        v[1] = max(x[1] for x in per.values())
        self.live_last[key] = now
        for ip in (f.src, f.dst):
            if self.s.is_internal(ip) or ip in self.hosts:
                self.touch_host(ip, now, "NetFlow")
        if f.probes:
            self.live_probe[key] += f.probes
        if f.exp:
            x = self.exporters.setdefault(f.exp, {"flows": 0, "last": 0})
            x["flows"] += f.flows
            x["last"] = now
            # a router reports other people's traffic; an ordinary machine with a flow exporter only its own
            dev = self.router_of(f.exp)
            x["seen"] = x.get("seen", 0) + f.flows
            if dev in (self.router_of(f.src), self.router_of(f.dst)):
                x["own"] = x.get("own", 0) + f.flows
            ga, gb = self.gid(f.src), self.gid(f.dst)
            if ga == gb and dev not in (self.router_of(f.src), self.router_of(f.dst)):
                x["near"] = x.get("near", 0) + f.flows      # between two others in one network: nothing a router forwards
            if x["seen"] > 20000:                 # recent traffic counts most
                x["seen"], x["own"], x["near"] = x["seen"] / 2, x.get("own", 0) / 2, x.get("near", 0) / 2
            x["intra" if ga == gb else "inter"] = x.get("intra" if ga == gb else "inter", 0) + f.bytes
            # who talks to whom, as each device reports it: a hypervisor reports only traffic of its own VMs
            pairs = self.exp_pairs.setdefault(f.exp, {})
            pk = (f.src, f.dst) if f.src < f.dst else (f.dst, f.src)
            if pk in pairs or len(pairs) < 20000:
                pairs[pk] = pairs.get(pk, 0) + f.flows
            if self.is_hypervisor(f.exp):      # a hypervisor's view says nothing about routing
                return
            if ga != gb:
                p = self.paths.setdefault((ga, gb) if ga < gb else (gb, ga), {"via": {}, "last": 0})
                p["via"][f.exp] = p["via"].get(f.exp, 0) + f.bytes
                p["last"] = now

    def gid(self, ip: str) -> str:
        g, _, inside = self.s.group_of(ip)
        return g if inside else "net"

    def hear(self, what: str, now: int) -> None:
        if now - self.heard.get(what, 0) >= 60:
            self.heard[what] = now
            self.store.meta_set("heard", json.dumps(self.heard))

    def add_event(self, e: Event, now: int) -> None:
        if e.kind == "dhcp":
            if e.action == "deassigned":
                self.store.add_event(now, "dhcp", e.src, "", f"DHCP lease released by {e.mac}", {"mac": e.mac})
                return
            h = self.touch_host(e.src, now, "DHCP lease", e.name, "dhcp" if e.name else "", e.mac)
            self.store.add_event(now, "dhcp", e.src, "", f"DHCP lease {e.src} for {e.mac}" + (f" ({e.name})" if e.name else ""),
                                 {"mac": e.mac, "name": e.name})
            self.publish("event", {"ip": h["ip"]})
            return
        # login
        if now - (e.extra.get("at") or now) > 3600:
            return                          # a collector that was just installed, or was cut off, sends what is long over
        if e.extra.get("system") in ("windows", "mssql", "iis", "postgresql", "webform"):
            if e.ok and not self.failed_before(e.src, now):
                return                      # an ordinary day at the office; only a login after failures says something
            e.target = self.findings.ip_of(e.name)[0] or e.target        # the log names the server, not its address
            self.findings.note_name(e.name, now)
        if e.target and e.src == e.target:                   # behind a proxy the server sees only itself
            e.src = ""
        if e.target:
            self.touch_host(e.target, now, "login", e.name, "log" if e.name else "")
        if e.src:
            self.touch_host(e.src, now, "login")
        if e.vpn_ip:
            self.touch_host(e.vpn_ip, now, "VPN login", f"vpn: {e.user}" if e.user else "", "vpn")
        ok = "successful" if e.ok else ("failed" if e.ok is False else "")
        text = f"{ok.capitalize() or 'Login'} {e.method} login" + (f" of {e.user}" if e.user else "") + \
               (f" from {self.name_of(e.src)}" + (f" ({e.src})" if self.name_of(e.src) != e.src else "") if e.src else "") + (f" to {self.name_of(e.target)}" if e.target else (f" to {e.name}" if e.name else "")) + \
               (f" ({e.extra['reason']})" if e.extra.get("reason") else "")
        if not e.target and not e.src:
            return
        self.store.add_event(now, "login_ok" if e.ok else ("login_fail" if e.ok is False else "login"),
                             e.target or e.src, e.src, text, {"user": e.user, "method": e.method, "vpn_ip": e.vpn_ip})
        if e.ok is False and e.src:
            self.fails.append((now, e.src, e.target, e.user, "" if e.target else e.name))
            acct = e.user.lower().split("\\")[-1].split("@")[0].strip()
            if acct and acct != "-":
                site = self.s.site_of(e.target) or ("" if e.target else self.s.site_of(e.src))
                where = site or (self.s.group_of(e.target)[0] if e.target else e.name)
                self.acct_fails.append((now, e.src, e.target, acct, "" if e.target else e.name, f"{acct}|{where}", site))
        if e.ok and e.src:             # got in after many wrong passwords: the password may have been guessed
            need = int(self.s["detection"].get("guessed_min_fails", 8)) if self.s.is_internal(e.src) or e.extra.get("system") == "webform" else 1      # visitors of a web page mistype too
            for rule in LOGIN_RULES:
                a = self.alarms.get((rule, e.src))
                if a and a["count"] >= need and now - a["last"] <= int(self.s["detection"]["alarm_quiet_minutes"]) * 60:
                    self.raise_level(a, 4, "guessed", now)
        self.publish("event", {"ip": e.target or e.src})

    # ---- time -----------------------------------------------------------
    def roll(self, now: int) -> None:
        """Close the live minute into archive A."""
        try:
            self.new_behaviour(self.live_ts, self.baseline.learn(self.live_ts, self.live, self.live_probe))
            self.baseline.flush(now)
            self.regular.minute(self.live_ts, self.live, self.live_probe)
        except Exception:   # learning must never stop the archives
            import logging
            logging.getLogger("aunox").exception("baseline")
        self.save_routing(now)
        self.m365.save(now)
        if self.live:
            self.store.write_minute(self.live_ts, dict(self.live), self.protected())
        else:
            self.store.write_minute(self.live_ts, {}, self.protected())
        self.live = defaultdict(lambda: [0, 0])
        self.live_last = {}
        self.live_probe = defaultdict(int)
        self.live_exp = defaultdict(dict)
        for exp in list(self.exp_pairs):        # forget slowly (half-life about 2 h)
            d = {k: v * 0.994 for k, v in self.exp_pairs[exp].items() if v * 0.994 >= 0.5}
            if d:
                self.exp_pairs[exp] = d
            else:
                del self.exp_pairs[exp]
        self.live_ts = now - now % 60

    def tick(self, now: int) -> None:
        if now >= self.live_ts + 60:
            self.roll(now)
        if now - self._last_rules >= 5:
            self._last_rules = now
            self.run_rules(now)
            self._rules_ok = now
            self.publish("tick", {"now": now, "alarms": len(self.alarms)})
        if now - self._last_persist >= 15:
            self.persist(now)
        if now - self._last_regular >= 600:
            self._last_regular = now
            self.regular.check(now)
        if now - self._last_prune >= 3600:
            self._last_prune = now
            self.store.prune_status(now, int(self.s["archives"]["status_hours"]))
            for ip in [ip for ip, h in self.hosts.items() if h["last_seen"] < now - int(self.s["archives"]["status_hours"]) * 3600]:
                del self.hosts[ip]
            self.recent_alarms = [a for a in self.recent_alarms if a["last"] >= now - 24 * 3600]
            self.baseline.prune(now)
            self.findings.prune(now)
            self.regular.prune(now)

    def new_behaviour(self, ts: int, keys: list[tuple]) -> None:
        """One event per host and minute for traffic never seen before (after the learning period)."""
        if not keys or not self.s["baseline"].get("events", True):
            return
        by: dict[str, list] = defaultdict(list)
        for k in keys:
            who = k[0] if k[0] != BASE_INET else k[1]
            by[who].append(k)
        for who, all_ks in list(by.items())[:50]:
            admin = [k for k in all_ks if self.baseline.is_admin(k)]
            for title, ks in (("Admin access", admin), ("New behaviour", [k for k in all_ks if k not in admin])):
                if not ks:
                    continue
                parts = []
                for src, dst, port in ks[:5]:
                    other = dst if src == who else src
                    arrow = "→" if src == who else "←"
                    parts.append(f"{arrow} {'Internet' if other == BASE_INET else self.name_of(other)}:{port}")
                more = f" (+{len(ks) - 5} more)" if len(ks) > 5 else ""
                peer = ks[0][1] if ks[0][0] == who else ks[0][0]
                self.store.add_event(ts, "new_behaviour", who, "" if peer == BASE_INET else peer,
                                     f"{title}: {', '.join(parts)}{more}", {"keys": [list(k) for k in ks[:20]]})
            self.publish("event", {"ip": who})

    def save_routing(self, now: int) -> None:
        cut = now - 24 * 3600
        self.exporters = {k: v for k, v in self.exporters.items() if v["last"] >= cut}
        self.paths = {k: v for k, v in self.paths.items() if v["last"] >= cut}
        self.related.forget(now)
        self.store.meta_set("routing", json.dumps({"related": self.related.dump(), "exporters": self.exporters,
                                                   "paths": {"|".join(k): v for k, v in self.paths.items()}}))

    def router_of(self, exp: str) -> str:
        """Several exporter addresses can be one device ("Same device as" on the router menu)."""
        conf = self.s.data.get("routers") or {}
        seen = {exp}
        while (conf.get(exp) or {}).get("same_as") and conf[exp]["same_as"] not in seen:
            exp = conf[exp]["same_as"]
            seen.add(exp)
        return exp

    def is_hypervisor(self, exp: str) -> bool:
        conf = self.s.data.get("routers") or {}
        return (conf.get(self.router_of(exp)) or conf.get(exp) or {}).get("kind") == "hypervisor"

    def device_kind(self, exp: str) -> tuple[str, bool]:
        """What a NetFlow device is: (router | hypervisor | host, set by hand). Unless set by hand, a device
        that reports (almost) only its own traffic is an ordinary host with softflowd, winflowd or similar - a tenth
        may be strays its network card sees, more if they are between neighbours in one network, which no router
        forwards. A router is drawn once a device has reported other people's traffic, not before: a quiet machine
        can take hours to say much, a router shows within seconds what it is."""
        dev = self.router_of(exp)
        conf = self.s.data.get("routers") or {}
        kind = (conf.get(dev) or {}).get("kind")
        if kind in ("router", "hypervisor", "host"):
            return kind, True
        seen = own = near = 0
        for ip, v in self.exporters.items():
            if self.router_of(ip) == dev:
                seen += v.get("seen", 0)
                own += v.get("own", 0)
                near += v.get("near", 0)
        foreign = seen - near - own                    # what only a router would forward
        if own >= 0.9 * seen or (foreign <= 0.1 * (seen - near) and (seen < 20 or own >= 0.5 * seen)):
            return "host", False
        return ("host" if any(self.own_addresses(ip) for ip in self.exporters if self.router_of(ip) == dev) else "router"), False

    def own_addresses(self, exp: str) -> list[str]:
        """The addresses of a machine with several network cards that sends NetFlow under one of them.
        It sees itself talk to many neighbours inside a network, which a router never does (there each neighbour
        only talks to the router); if a few such addresses are part of nearly everything it reports, they are its own."""
        x = self.exporters.get(exp)
        if x is None:
            return []
        if x.get("own_at") == self.live_ts:           # worked out once a minute, kept over restarts
            return x.get("addrs", [])
        x["own_at"] = self.live_ts
        pairs = self.exp_pairs.get(exp) or {}
        total = sum(pairs.values())
        if total < 50:
            return x.get("addrs", [])
        near: dict[str, set] = defaultdict(set)
        for a, b in pairs:
            if self.s.is_internal(a) and self.gid(a) == self.gid(b):
                near[a].add(b)
                near[b].add(a)
        cand = {ip for ip, n in near.items() if len(n) >= 2} | {exp}
        left, mine = dict(pairs), []
        while cand and len(mine) < 4:
            cover = {c: sum(n for p, n in left.items() if c in p) for c in cand}
            best = max(cover, key=lambda c: (cover[c], c))
            if not cover[best]:
                break
            mine.append(best)
            cand.discard(best)
            left = {p: n for p, n in left.items() if best not in p}
        x["addrs"] = sorted(mine) if sum(left.values()) <= 0.1 * total else []
        return x["addrs"]

    def vms(self) -> dict:
        """Which host runs on which hypervisor. A hypervisor reports only connections that touch one of its
        VMs, so its VMs are the fewest hosts that cover every connection it reports: a host it reports talking
        to the Internet is surely one; then, greedily, the host with most of the still uncovered peers (servers
        talk to many, clients that only use a VM do not). Worked out at most once a minute."""
        stamp = self.live_ts
        if self._vms[0] == stamp:
            return self._vms[1]
        out: dict[str, tuple[str, float]] = {}
        inside = self.s.is_internal
        for exp, pairs in self.exp_pairs.items():
            if not self.is_hypervisor(exp):
                continue
            hv = self.router_of(exp)
            chosen: set[str] = set()
            open_edges: dict[str, set] = defaultdict(set)
            for a, b in pairs:
                ia, ib = inside(a), inside(b)
                if ia and not ib:
                    chosen.add(a)
                elif ib and not ia:
                    chosen.add(b)
                elif ia and ib:
                    open_edges[a].add(b)
                    open_edges[b].add(a)
            for v in chosen:                       # their connections are covered
                for p in open_edges.pop(v, ()):
                    open_edges[p].discard(v)
            while True:
                left = {k: v for k, v in open_edges.items() if v}
                if not left:
                    break
                v = max(left, key=lambda k: (len(left[k]), k))
                chosen.add(v)
                for p in open_edges.pop(v):
                    open_edges[p].discard(v)
            for v in chosen:
                if v == hv or v == exp:
                    continue
                w = sum(n for (a, b), n in pairs.items() if v in (a, b))
                if v not in out or w > out[v][1]:
                    out[v] = (hv, w)
        res = {ip: hv for ip, (hv, _) in out.items()}
        self._vms = (stamp, res)
        return res

    def hypervisors(self) -> set:
        """Hypervisors: NetFlow devices marked so, and any host marked so by hand (it need not send NetFlow)."""
        conf = self.s.data.get("routers") or {}
        return {self.router_of(x) for x in self.exporters if self.is_hypervisor(x)} | \
               {ip for ip, c in conf.items() if (c or {}).get("kind") == "hypervisor"}

    def runs_on(self, ip: str) -> str:
        manual = (self.s.data.get("vms") or {}).get(ip)
        if manual is not None:
            return manual if manual in self.hypervisors() else ""     # "" = placed by hand on none
        return self.vms().get(ip, "")

    def primary(self, groups: dict) -> str:
        """The network in the middle: chosen in the UI, else the one holding the monitoring tools."""
        want = str(self.s["ui"].get("primary") or "")
        if want in groups:
            return want
        count: dict[str, int] = defaultdict(int)
        for ip, r in (self.s["roles"] or {}).items():
            if r == "monitoring":
                count[self.gid(ip)] += 1
        inside = [g for g in groups if g in count and not groups[g]["internet"]]
        return max(inside, key=lambda g: count[g]) if inside else ""

    def router_sites(self, devs) -> dict:
        """The site each router belongs to: set by hand, else the one site whose networks it stands in as the gateway,
        else the site that has a part in most of what it reports, by bytes and by number of network pairs. (The address
        it reports from says little by itself: often that is a tunnel to another site.)"""
        conf = self.s.data.get("routers") or {}
        memo: dict[str, str] = {}
        def site(gid: str) -> str:
            if gid not in memo:
                memo[gid] = self.s.site_of_group(gid)
            return memo[gid]
        total: dict[str, float] = defaultdict(float)
        got: dict[str, dict] = {d: defaultdict(lambda: [0.0, 0]) for d in devs}
        full: dict[str, list] = {d: [0.0, 0] for d in devs}
        for (a, b), v in self.paths.items():
            # a network without a site counts as one of its own, so that its router does not go to a neighbour's site
            sites = {site(g) or "?" + g for g in (a, b) if g != "net"}
            via: dict[str, float] = defaultdict(float)
            for exp, by in v["via"].items():
                via[self.router_of(exp)] += by
            for s in sites:
                total[s] += max(via.values(), default=0)
            for d, by in via.items():
                if d in got:
                    full[d][0] += by
                    full[d][1] += 1
                    for s in sites:
                        got[d][s][0] += by
                        got[d][s][1] += 1
        homes = self.router_homes(devs)
        out = {}
        for d in devs:
            manual = (conf.get(d) or {}).get("site")
            if manual is not None:
                out[d] = str(manual)
                continue
            if homes.get(d):
                out[d] = self._router_site[d] = homes[d]
                continue
            by, n = full[d]
            score = {s: ((x[0] / by if by else 0) + x[1] / n) / 2 for s, x in got[d].items()}
            best = max(score, key=lambda s: (round(score[s], 1), -total[s]), default="")
            if best.startswith("?") or (best and score[best] < 0.5):
                best = ""
            old = self._router_site.get(d, "")           # do not hop between two sites that are nearly equal
            if old in score and score[old] >= 0.4 and score[old] > score.get(best, 0) - 0.15:
                best = old
            out[d] = self._router_site[d] = best
        return out

    def router_homes(self, devs) -> dict:
        """Router -> the site it is the gateway of. A device is known by its addresses and by its name: a router that
        reports from a tunnel has the same name on its own network. The first or last address of a network counts
        most; any other place where it has its name counts if there is no such address."""
        names = {}
        for d in devs:
            n = self.name_of(d).lower()
            if n != d.lower():
                names.setdefault(n, d)
        found: dict[str, tuple[set, set]] = {d: (set(), set()) for d in devs}
        for ip in {*self.hosts, *(self.s["hosts"] or {}), *self.exporters}:
            exp = self.router_of(ip)
            d = exp if exp in found else names.get(self.name_of(ip).lower())
            site = self.s.site_of(ip) if d else ""
            if not site:
                continue
            try:
                net = ipaddress.ip_network(self.gid(ip), strict=False)
                edge = int(ipaddress.ip_address(ip)) in (int(net.network_address) + 1, int(net.broadcast_address) - 1)
            except ValueError:
                edge = False
            if edge:
                found[d][0].add(site)
            elif ip not in self.exporters:       # where it reports from may be the far end of a tunnel
                found[d][1].add(site)
        out = {}
        for d, (gateway, other) in found.items():
            sites = gateway or other
            if len(sites) == 1:
                out[d] = next(iter(sites))
        return out

    def routing(self, groups: dict) -> dict:
        """Routers (NetFlow exporters), the gateway of each group, and which router joins two groups."""
        roles = self.s["roles"] or {}
        confirmed = self.s.data.get("routers") or {}
        dev: dict[str, dict] = {}
        real = {ip for ip in self.exporters if self.device_kind(ip)[0] == "router"}
        for ip, v in self.exporters.items():
            if ip not in real:
                continue
            d = dev.setdefault(self.router_of(ip), {"flows": 0, "addresses": [], "intra": 0, "inter": 0})
            d["flows"] += v["flows"]
            d["addresses"].append(ip)
            d["intra"] += v.get("intra", 0)
            d["inter"] += v.get("inter", 0)
        # a router rarely sees traffic inside one network; a device that reports much of it is probably a hypervisor or switch
        sites = self.router_sites(dev)
        routers = [{"id": rid, "site": sites[rid], "site_set": (confirmed.get(rid) or {}).get("site") is not None, "name": self.name_of(rid) if rid.count(".") == 3 or ":" in rid else rid, "flows": v["flows"],
                    "addresses": sorted(v["addresses"]), "model": str((confirmed.get(rid) or {}).get("model", "")),
                    "suggest_hv": v["intra"] >= 0.5 * v["inter"] and v["intra"] > 0}
                   for rid, v in sorted(dev.items(), key=lambda x: -x[1]["flows"])]
        gws = {}
        for gid, g in groups.items():
            if g["internet"]:
                gws[gid] = {"ip": "", "name": "NAT"}
                continue
            cand = [ip for ip in self.exporters if ip in real and self.gid(ip) == gid] + \
                   sorted(ip for ip, r in roles.items() if r == "router" and self.gid(ip) == gid)
            if not cand and "/" in gid:
                net = gid.split("/")[0]
                one = net[:net.rfind(".") + 1] + "1" if net.count(".") == 3 else ""
                if one and one in self.hosts:
                    cand = [one]
            gws[gid] = {"ip": cand[0], "name": self.name_of(cand[0])} if cand else {"ip": "", "name": "gateway"}
        paths = []
        for (a, b), v in self.paths.items():
            if a in groups and b in groups:
                via: dict[str, int] = defaultdict(int)
                for exp, by in v["via"].items():
                    if exp in real:
                        via[self.router_of(exp)] += by
                if via:
                    top = max(via.values())          # strays are not on the path
                    via = {k: x for k, x in via.items() if x >= 0.05 * top}
                    paths.append({"a": a, "b": b, "via": [k for k, _ in sorted(via.items(), key=lambda x: -x[1])],
                                  "bytes": sum(via.values())})
        return {"routers": routers, "gateways": gws, "paths": paths}

    def persist(self, now: int) -> None:
        self._last_persist = now
        rows = [self.hosts[ip] for ip in self.dirty if ip in self.hosts]
        self.dirty.clear()
        self.store.upsert_hosts(rows)

    def shutdown(self) -> None:
        now = int(time.time())
        self.persist(now)
        try:
            self.baseline.flush(now)
            self.save_routing(now)
        except Exception:
            pass
        if self.live:
            self.store.write_minute(self.live_ts, dict(self.live), self.protected())
        for a in self.alarms.values():
            self.store.save_alarm(a)
        self.store.checkpoint()

    # ---- detection ------------------------------------------------------
    def protected(self) -> set[str]:
        out = set()
        for a in list(self.alarms.values()) + self.recent_alarms:
            out.add(a["src"])
            out.update(a["targets"].keys())
        out |= {ip for ip in self.s["hosts"] or {}}
        if self.services:
            out |= self.services.addresses()
        return out

    def run_rules(self, now: int) -> None:
        det = self.s["detection"]
        roles = self.s["roles"] or {}
        ignore = set(det.get("ignore_sources") or []) | {ip for ip, r in roles.items() if r == "scanner"}
        no_scan = {ip for ip, r in roles.items() if r in ("monitoring", "router")}
        outbound = bool(det.get("outbound_internet_scans"))
        longest = max(det["failed_logins"]["window_s"], det["password_spraying"]["window_s"])
        while self.fails and self.fails[0][0] < now - longest:
            self.fails.popleft()
        scan_win = max(det["vertical_scan"]["window_s"], det["horizontal_scan"]["window_s"])
        while self.probes and self.probes[0][0] < now - scan_win:
            self.probes.popleft()

        # failed logins and spraying: per source
        by_src: dict[str, list] = defaultdict(list)
        for ev in self.fails:
            by_src[ev[1]].append(ev)
        for src, evs in by_src.items():
            if src in ignore:
                continue
            w = [e for e in evs if e[0] >= now - det["failed_logins"]["window_s"]]
            if len(w) >= det["failed_logins"]["count"]:
                self._evidence("failed_logins", src, now, [(e[0], e[2] or "?", 1, {"user": e[3], "tname": e[4]}) for e in w])
            w = [e for e in evs if e[0] >= now - det["password_spraying"]["window_s"]]
            users = {e[3] for e in w if e[3]}
            if len(users) >= det["password_spraying"]["users"]:
                self._evidence("password_spraying", src, now, [(e[0], e[2] or "?", 1, {"user": e[3], "tname": e[4]}) for e in w])

        # one account from many addresses: each of them stays below the limits above
        cfg = det["account_attack"]
        quiet_s = int(det["alarm_quiet_minutes"]) * 60
        while self.acct_fails and self.acct_fails[0][0] < now - cfg["window_s"]:
            self.acct_fails.popleft()
        by_acct: dict[str, dict[str, list]] = defaultdict(lambda: defaultdict(list))
        for ev in self.acct_fails:
            if ev[1] not in ignore:
                by_acct[ev[5]][ev[1]].append(ev)
        for key, srcs in by_acct.items():
            if len(srcs) < cfg["sources"]:
                continue
            first = next(iter(srcs.values()))[0]
            info = {"account": first[3], "account_key": key, "site": first[6], "sources": len(srcs), "from": list(srcs)[:20]}
            # only addresses still at it raise an alarm of their own; the others are listed in it
            live = [s for s, evs in srcs.items() if evs[-1][0] >= now - quiet_s][-30:]
            for src in live:
                self._evidence("account_attack", src, now, [(e[0], e[2] or "?", 1, {"user": e[3], "tname": e[4]}) for e in srcs[src]], info)

        # scans: per source, small flows only
        per_src: dict[str, list] = defaultdict(list)
        for p in self.probes:
            if p[1] in no_scan:
                continue
            if not outbound and not self.s.is_internal(p[2]) and self.s.is_internal(p[1]):
                continue                     # internal host -> Internet: browsing, CDNs, NAT; not a scan
            per_src[p[1]].append(p)
        for src, ps in per_src.items():
            if src in ignore:
                continue
            w = [p for p in ps if p[0] >= now - det["vertical_scan"]["window_s"]]
            ports_by_dst: dict[str, set] = defaultdict(set)
            w = [p for p in w if not self.related.covers(p[1], p[2], p[3])]
            for p in w:
                ports_by_dst[p[2]].add(p[3])
            for dst, ports in ports_by_dst.items():
                if len(ports) >= det["vertical_scan"]["ports"]:
                    self._evidence("vertical_scan", src, now, [(p[0], p[2], p[4], {"port": p[3], "proto": p[5]}) for p in w if p[2] == dst])
            w = [p for p in ps if p[0] >= now - det["horizontal_scan"]["window_s"]]
            dsts_by_port: dict[int, set] = defaultdict(set)
            for p in w:
                dsts_by_port[p[3]].add(p[2])
            for port, dsts in dsts_by_port.items():
                if len(dsts) >= det["horizontal_scan"]["hosts"]:
                    self._evidence("horizontal_scan", src, now, [(p[0], p[2], p[4], {"port": p[3], "proto": p[5]}) for p in w if p[3] == port])

        try:
            self.m365.run(now, ignore)
        except Exception:   # one source of logs must not stop the rules for the others
            import logging
            logging.getLogger("aunox").exception("m365")
        try:
            self.web.run(now, ignore)
        except Exception:
            import logging
            logging.getLogger("aunox").exception("web")

        # close quiet alarms
        quiet = int(det["alarm_quiet_minutes"]) * 60
        for key, a in list(self.alarms.items()):
            if a["last"] < now - quiet and alarm_level(a) < 3:
                a["active"] = False
                if a["detail"].get("event_last") and all(is_node(t) for t in a["targets"]):
                    a["last"] = a["detail"]["event_last"]          # when it happened, not when we heard of it
                self.store.save_alarm(a)
                self.store.add_event(now, "alarm_end", a["src"], "", f"{RULE_TITLES[a['rule']]} from {self.name_of(a['src'])} ended", {"rule": a["rule"]})
                del self.alarms[key]
                self.recent_alarms.append(a)
                self.publish("alarm", {"rule": a["rule"], "src": a["src"], "active": False})

    def _evidence(self, rule: str, src: str, now: int, items: list[tuple], info: dict | None = None, late: bool = False) -> None:
        """items: (ts, target, weight, detail). Only evidence newer than the alarm has seen is counted; with late the
        caller has seen to that, because its events do not come in order."""
        key = (rule, src)
        a = self.alarms.get(key)
        new = False
        if a is None:
            a = {"id": None, "rule": rule, "src": src, "start": min(i[0] for i in items), "last": now, "count": 0,
                 "active": True, "targets": {}, "detail": {"users": [], "ports": []}, "seen": 0}
            self.alarms[key] = a
            new = True
        seen = a.get("seen", 0)
        fresh = [i for i in items if i[0] > seen] if not (new or late) else items
        if not fresh:
            return
        cap = int(self.s["detection"].get("max_targets_stored", 200))
        for ts, target, weight, det in fresh:
            a["count"] += weight
            if target in a["targets"] or len(a["targets"]) < cap:
                a["targets"][target] = a["targets"].get(target, 0) + weight
            else:
                a["detail"]["other_targets"] = a["detail"].get("other_targets", 0) + weight
            if det.get("user") and det["user"] not in a["detail"]["users"] and len(a["detail"]["users"]) < 20:
                a["detail"]["users"].append(det["user"])
            if det.get("port") is not None and det["port"] not in a["detail"]["ports"] and len(a["detail"]["ports"]) < 64:
                a["detail"]["ports"].append(det["port"])
                if det.get("proto"):
                    a["detail"].setdefault("protos", {})[str(det["port"])] = [det["proto"]]
            names = a["detail"].setdefault("target_names", [])          # servers known only by name
            if det.get("tname") and det["tname"] not in names and len(names) < 20:
                names.append(det["tname"])
        if info:
            a["detail"].update(info)
        if late:
            a["start"] = min(a["start"], *(i[0] for i in items))
        else:
            a["seen"] = max(i[0] for i in items)
        a["last"] = now
        for ip in [src, *list(a["targets"].keys())[:20]]:
            if ip != "?" and (ip == src or rule not in SCAN_RULES):     # a scan does not prove that its targets exist
                self.touch_host(ip, now, "alarm")
        # scanning and trying passwords from the same source, within a day: more than curiosity
        others = LOGIN_RULES if rule not in LOGIN_RULES else SCAN_RULES
        if (rule not in WEB_RULES or self.s.is_internal(src)) and any(b["src"] == src and b["rule"] in others and not b["detail"].get("dismissed") and b["last"] >= now - 86400
               for b in [*self.alarms.values(), *self.recent_alarms]):
            self.raise_level(a, 4, "scan_login", now)
        self.send_alarm(a, now)
        a["id"] = self.store.save_alarm(a)
        if new:
            tnames = ", ".join(([self.name_of(t) for t in a["targets"] if t != "?"] + a["detail"].get("target_names", []))[:3])
            self.store.add_event(now, "alarm", src, "",
                                 f"{RULE_TITLES[rule]} from {self.name_of(src)} against {tnames}", {"rule": rule})
            for t in (x for x in a["targets"] if x != "?"):
                self.store.add_event(now, "alarm", t, src, f"{RULE_TITLES[rule]} from {self.name_of(src)}", {"rule": rule})
        self.publish("alarm", {"rule": rule, "src": src, "active": True, "new": new})

    def failed_before(self, src: str, now: int) -> bool:
        return any(f[1] == src for f in self.acct_fails) or \
            any((r, src) in self.alarms for r in LOGIN_RULES)

    def alarm_site(self, a: dict) -> str:
        for t in list(a["targets"])[:20]:
            if t != "?" and self.s.site_of(t):
                return self.s.site_of(t)
        return a["detail"].get("site") or (self.s.site_of(a["src"]) if self.s.is_internal(a["src"]) else "")

    def send_alarm(self, a: dict, now: int) -> None:
        if self.outputs:
            self.outputs.alarm(a, alarm_level(a), RULE_TITLES[a["rule"]], self.name_of, now, self.alarm_site(a),
                               [(t.partition(":")[2], self.m365.tenant_name(t.partition(":")[2])) for t in a["targets"] if is_node(t) and ":" in t])

    def status(self) -> dict:
        """For the message Graylog gets every five minutes: are the rules running, and does anything come in?"""
        now = int(time.time())
        out, bad = {"open_alarms": len(self.alarms)}, []
        if now - max(self._rules_ok, self.started) > 60:
            bad.append("the rules are not running")
        for feed, field, what in (("flows", "last_flow_s", "NetFlow"), ("events", "last_log_s", "logs")):
            last = self.feeds[feed].last
            if last:
                out[field] = max(0, now - last)
                if self.store.meta_get(f"had_{feed}") != "1":
                    self.store.meta_set(f"had_{feed}", "1")
            elif self.store.meta_get(f"had_{feed}") != "1":
                continue                # this aunox never had any
            if now - (last or self.started) > 600:
                bad.append(f"no {what} for {(now - (last or self.started)) // 60} min")
        # the detector reports at least once an hour; one that was taken away is not missed for longer than a week
        last = int(self.findings.state.get("last") or 0)
        if self.findings.enabled() and last > now - 7 * 86400 and now - max(last, self.started) > 7200:
            bad.append(f"the log anomaly detector is silent for {(now - last) // 3600} h")
        return {"state": "error" if bad else "ok", "text": "error: " + ", ".join(bad) if bad else "ok", **out}

    def reopen(self, rule: str, src: str, now: int) -> dict | None:
        """The alarm of this rule and source, also one that closed within a day: what it feared has just happened."""
        a = self.alarms.get((rule, src))
        if a is None:
            a = next((b for b in reversed(self.recent_alarms) if (b["rule"], b["src"]) == (rule, src)
                      and b["last"] >= now - 86400 and not b["detail"].get("dismissed")), None)
            if a:
                self.recent_alarms.remove(a)
                a["active"], a["last"] = True, now
                self.alarms[(rule, src)] = a
        return a

    def raise_level(self, a: dict, level: int, why: str, now: int) -> None:
        if alarm_level(a) >= level:
            if why == "guessed" and a["detail"].get("why") == "guessed_mfa":       # now past the second factor as well
                a["detail"].update(why=why, sent={}, raised=True)       # worth a message of its own
                a["detail"].pop("alarm_id", None)
            else:
                return
        a["detail"].update(level=level, why=why)
        self.send_alarm(a, now)
        a["id"] = self.store.save_alarm(a)
        text = {"guessed": "Successful login after repeated failed ones", "guessed_mfa": "Right password after repeated wrong ones, stopped by the second factor", "scan_login": "Scanning and password attempts"}[why]
        self.store.add_event(now, "alarm", a["src"], "", f"Serious: {text} from {self.name_of(a['src'])}", {"rule": a["rule"], "level": level})
        self.publish("alarm", {"rule": a["rule"], "src": a["src"], "active": True, "new": True})

    def dismiss(self, now: int, match) -> int:
        """Close and hide alarms for which match(alarm) is true (false positives). They stay on the host page."""
        n = 0
        for key, a in list(self.alarms.items()):
            if match(a):
                a["active"] = False
                a["detail"]["dismissed"] = True
                self.store.save_alarm(a)
                del self.alarms[key]
                self.recent_alarms.append(a)
                n += 1
        for a in self.recent_alarms:
            if not a["detail"].get("dismissed") and match(a):
                a["detail"]["dismissed"] = True
                self.store.save_alarm(a)
                n += 1
        if n:
            self.publish("alarm", {"dismissed": n})
        return n

    def only_related(self, a: dict) -> bool:
        """A port scan alarm made of nothing but the extra connections of FTP or NFS."""
        d = a["detail"]
        return a["rule"] == "vertical_scan" and bool(a["targets"]) and bool(d.get("ports")) and not d.get("other_targets") and \
            all(self.related.covers(a["src"], t, p) for t in a["targets"] for p in d["ports"])

    def dismiss_source(self, ip: str, now: int | None = None) -> int:
        now = now or int(time.time())
        # an attack on one account is one thing, however many addresses take part
        keys = {a["detail"].get("account_key") for a in [*self.alarms.values(), *self.recent_alarms] if a["src"] == ip} - {None}
        n = self.dismiss(now, lambda a: a["src"] == ip or a["detail"].get("account_key") in keys)
        if n:
            self.store.add_event(now, "alarm_end", ip, "", f"{n} alarm(s) from {self.name_of(ip)} dismissed", {})
        return n

    def dismiss_obsolete(self, now: int) -> int:
        """Alarms the current rules would not raise: exempt roles, or scans from inside towards the Internet only."""
        roles = self.s["roles"] or {}
        outbound = bool(self.s["detection"].get("outbound_internet_scans"))
        internal = self.s.is_internal

        def obsolete(a):
            if roles.get(a["src"]) == "scanner":
                return True
            if a["rule"] in ("vertical_scan", "horizontal_scan"):
                if roles.get(a["src"]) in ("router", "monitoring"):
                    return True
                if not outbound and internal(a["src"]) and a["targets"] and not any(internal(t) for t in a["targets"]):
                    return True
            return False
        return self.dismiss(now, obsolete)

    def alarms_view(self, since: int, include_dismissed: bool = False, now: int | None = None) -> list[dict]:
        """active: open (levels 3 and 4 until dismissed); live: still going on."""
        out = []
        quiet = (now or int(time.time())) - int(self.s["detection"]["alarm_quiet_minutes"]) * 60
        for a in list(self.alarms.values()) + self.recent_alarms:
            if a["detail"].get("dismissed") and not include_dismissed:
                continue
            if a["active"] or a["last"] >= since:
                out.append({"rule": a["rule"], "title": RULE_TITLES[a["rule"]], "src": a["src"], "src_name": self.name_of(a["src"]),
                            "start": a["start"], "last": a["last"], "count": a["count"], "active": a["active"],
                            "level": alarm_level(a), "live": a["active"] and a["last"] >= quiet,
                            "mitre": mitre.labels(a["rule"], self.s.is_internal(a["src"]), a["detail"].get("why", "")),
                            "site": self.alarm_site(a), "targets": a["targets"], "detail": a["detail"]})
        return sorted(out, key=lambda x: (not x["active"], -x["level"], -x["last"]))

    # ---- views ----------------------------------------------------------
    def _pairs(self, window_s: int, now: int, protos: dict | None = None) -> list[tuple]:
        """(src, dst, port, conns, bytes, last_ts) for the window, from the finest archive that covers it.
        protos is filled with (src, dst, port) -> protocols seen."""
        def note(s, d, port, proto):
            if protos is not None and proto:
                protos.setdefault((s, d, port), set()).add(PROTO.get(proto, proto))
        since = now - window_s
        out: list[tuple] = []
        a_from = since
        if window_s > self.store.span("a"):
            if window_s > self.store.span("b"):
                c_end = 0
                for ts, ip, conns, bo, bi, _, peers, _ in self.store.rows_c(since):
                    tot = sum(json.loads(peers).values()) or 1
                    for peer, b in json.loads(peers).items():
                        if ip < peer or peer == INTERNET_OTHER:   # each pair once
                            out.append((ip, peer, -1, max(1, round(conns * b / tot)), b, ts + self.store.step("c")))
                    c_end = max(c_end, ts + self.store.step("c"))
                b_from = max(since, c_end)
            else:
                b_from = since
            b_end = b_from
            for ts, s, d, conns, b, _, ports in self.store.rows_b(b_from):
                p = json.loads(ports) or {"0": conns}
                tot = sum(p.values()) or 1
                for port, pc in p.items():
                    port, _, proto = port.partition("/")
                    note(s, d, int(port), proto)
                    out.append((s, d, int(port), pc, round(b * pc / tot), ts + self.store.step("b")))
                b_end = max(b_end, ts + self.store.step("b"))
            a_from = max(b_from, b_end)
        for ts, s, d, port, proto, conns, b in self.store.rows_a(a_from):
            note(s, d, port, proto)
            out.append((s, d, port, conns, b, ts + self.store.step("a")))
        for (s, d, port, proto), (conns, b) in self.live.items():
            note(s, d, port, proto)
            out.append((s, d, port, conns, b, self.live_last.get((s, d, port, proto), now)))
        return out

    def graph(self, window_min: int, now: int | None = None, inet: str = "top") -> dict:
        """inet: top (busiest Internet addresses, rest folded), net16 (Internet grouped by /16), hidden."""
        now = now or int(time.time())
        window_s = max(60, min(window_min * 60, self.store.span("c")))
        protos: dict[tuple, set] = {}
        pairs = self._pairs(window_s, now, protos)
        alarms = self.alarms_view(now - window_s, now=now)
        max_inet = int(self.s["ui"]["max_internet_nodes"])
        max_tg = int(self.s["ui"].get("max_alarm_targets_shown", 10))
        internal = self.s.is_internal

        # Internet addresses that stay visible one by one: attackers from outside, the top targets of each alarm
        keep_always: set[str] = set()
        shown_targets: dict[int, list] = {}
        for i, a in enumerate(alarms):
            keep_always.add(a["src"])
            tg = sorted(a["targets"].items(), key=lambda x: -x[1])
            ext = [t for t, _ in tg if not internal(t)][:max_tg]
            shown_targets[i] = [t for t, _ in tg if internal(t)] + ext
            keep_always.update(ext)
        keep: set[str] = set(keep_always)
        ext_bytes: dict[str, int] = defaultdict(int)
        for s, d, _, _, b, _ in pairs:
            for ip in (s, d):
                if not internal(ip):
                    ext_bytes[ip] += b

        def net16(ip):
            return "net16:" + ".".join(ip.split(".")[:2]) if ip.count(".") == 3 else INTERNET_OTHER

        if inet != "hidden":      # named by the user: always one by one
            keep.update(self.services.addresses() if self.services else (), self.s["hosts"] or {})
        keep_nets: set[str] = set()
        if inet == "top":
            keep.update(sorted(ext_bytes, key=lambda x: -ext_bytes[x])[:max_inet])
        elif inet == "net16":   # the busiest /16 networks, the rest folded like in "top"
            nb: dict[str, int] = defaultdict(int)
            for ip, b in ext_bytes.items():
                if ip not in keep:
                    nb[net16(ip)] += b
            keep_nets = set(sorted(nb, key=lambda x: -nb[x])[:max_inet])

        # Microsoft 365: a circle for each tenant, with lines from the addresses that sign in most
        cloud: dict[str, list] = defaultdict(list)
        if inet != "hidden":
            for svc, src, n, last, users in self.store.sign_ins(now - window_s):
                cloud[svc].append((n, src, last, users))
            for svc, xs in cloud.items():
                xs.sort(key=lambda x: (-x[0], x[1]))
                # and always those that several people use: an office, or somebody trying one account after another
                many = sorted((x for x in xs[10:] if len(x[3]) > 1), key=lambda x: -len(x[3]))[:30]
                cloud[svc] = (xs[:10] + many, sum(x[0] for x in xs), set().union(*(x[3] for x in xs)))
                keep.update([svc, *(x[1] for x in cloud[svc][0])])

        hidden = {str(n.get("cidr")) for n in self.s["networks"] or [] if n.get("hidden")}

        def fold(ip):
            if ip in keep_always:            # attacks are shown even from a hidden network
                return ip
            if internal(ip):
                return None if hidden and self.s.group_of(ip)[0] in hidden else ip
            if ip in keep:
                return ip
            if inet == "hidden":
                return None
            if inet == "net16":
                n = net16(ip)
                return n if n in keep_nets else INTERNET_OTHER
            return INTERNET_OTHER

        edges: dict[tuple, dict] = {}
        nodes: dict[str, dict] = {}
        roles = self.s["roles"] or {}

        def node(ip):
            n = nodes.get(ip)
            if n is None:
                agg = ip == INTERNET_OTHER or ip.startswith("net16:")
                gid = "net" if agg else self.s.group_of(ip)[0]
                h = {} if agg else (self.hosts.get(ip) or {})
                name = f"{ip[6:]}.0.0/16" if ip.startswith("net16:") else self.name_of(ip)
                n = nodes[ip] = {"ip": ip, "name": name, "g": gid, "conns": 0, "bytes": 0, "att_out": 0, "att_in": 0,
                                 "first_seen": h.get("first_seen", 0), "via": h.get("first_via", ""), "mac": h.get("mac", ""),
                                 "role": roles.get(ip, ""), "agg": agg}
                if (self.s["hosts"] or {}).get(ip):
                    n["own"] = True                       # a name somebody gave it
                svc = self.services.names(ip) if self.services and not agg else []
                if svc:
                    n["svc"] = svc
                    n["svc_ports"] = self.services.ports(ip)
                if is_node(ip):
                    n.update(svc=[name], svc_ports=[443], m365=True, site=self.m365.site(ip.partition(":")[2]))
            return n

        mon = {ip for ip, r in roles.items() if r == "monitoring"}
        bl = self.baseline if self.baseline.enabled() else None
        admin: dict[tuple, dict] = {}                # who administers what, for the first time
        for s, d, port, conns, b, last in pairs:
            new = bool(bl and port >= 0 and bl.is_new(bl.key(s, d, port), now))
            if (internal(s) and not self.exists(s)) or (internal(d) and not self.exists(d)):
                continue                         # left over from a scan: nobody is there
            seen = protos.get((s, d, port), ())
            if new and bl.is_admin(bl.key(s, d, port)):
                x = admin.setdefault((s, d, port), {"src": s, "dst": d, "port": port, "src_name": self.name_of(s), "dst_name": self.name_of(d), "last": 0})
                x["last"] = max(x["last"], last)
            s, d = fold(s), fold(d)
            if s is None or d is None or s == d:
                continue
            na, nb = node(s), node(d)
            for n in (na, nb):
                n["conns"] += conns
                n["bytes"] += b
            k = (s, d) if s < d else (d, s)
            e = edges.setdefault(k, {"a": k[0], "b": k[1], "ports": defaultdict(int), "bytes": defaultdict(int), "last": 0, "attack": 0, "attacker": ""})
            e["mon"] = s in mon or d in mon
            e["ports"][port] += conns
            e["bytes"][port] += b
            if seen:
                e.setdefault("protos", {}).setdefault(port, set()).update(seen)
            e["last"] = max(e["last"], last)
            if new:
                e.setdefault("unusual", set()).add(port)
                na["unusual"] = nb["unusual"] = True

        for svc, (xs, total, people) in cloud.items():
            most = max(xs[0][0], 10)                    # the busiest address of this tenant; a few sign-ins are never a thick line
            node(svc).update(conns=total, signs=total, signers=len(people))
            for conns, src, last, users in xs:
                if fold(src) is None:
                    continue
                n = node(src)
                n["conns"] += conns
                n["signs"] = n.get("signs", 0) + conns
                n["signers"] = n.get("signers", 0) + len(users)
                k = (src, svc) if src < svc else (svc, src)
                e = edges.setdefault(k, {"a": k[0], "b": k[1], "ports": defaultdict(int), "bytes": defaultdict(int), "last": 0, "attack": 0, "attacker": ""})
                e["ports"][SIGN_INS] += conns
                e["bytes"][SIGN_INS] += 0
                e["signs"] = conns / most
                e["last"] = max(e["last"], last)

        for i, a in enumerate(alarms):
            src = a["src"]
            node(src)["att_out"] += a["count"]
            node(src)["lvl_out"] = max(node(src).get("lvl_out", 0), a["level"])
            if a["detail"].get("why"):
                node(src)["why"] = a["detail"]["why"]
            node(src)["att_t"] = node(src).get("att_t", 0) + len(a["targets"])
            for t, cnt in a["targets"].items():
                if a["rule"] in SCAN_RULES and internal(t) and t not in nodes and not self.exists(t):
                    node(src)["att_none"] = node(src).get("att_none", 0) + 1     # nobody there: counted, not drawn
                    continue
                if t == "?" or t not in shown_targets[i]:
                    continue
                node(t)["att_in"] += cnt
                node(t)["lvl_in"] = max(node(t).get("lvl_in", 0), a["level"])
                k = (src, t) if src < t else (t, src)
                e = edges.setdefault(k, {"a": k[0], "b": k[1], "ports": defaultdict(int), "bytes": defaultdict(int), "last": a["last"], "attack": 0, "attacker": ""})
                e["attack"] += cnt
                e["lvl"] = max(e.get("lvl", 0), a["level"])
                e["attacker"] = src
                e["mon"] = False
                e["last"] = max(e["last"], a["last"])

        # a tenant without sign-ins in this period stays on the graph for a week: gray, with the time of the last one
        if inet != "hidden":
            for tid, t in self.m365.tenants.items():
                svc = f"m365:{tid}"
                if svc not in nodes and t.get("last", 0) > now - 7 * 86400:
                    node(svc)["quiet"] = int(t["last"])

        new_min = int(self.s["ui"]["new_host_minutes"])
        for ip, h in self.hosts.items():   # hosts announced by DHCP or a login appear before their first flow
            if h["first_seen"] >= now - new_min * 60 and h["first_seen"] > self.installed + new_min * 60 and self.s.is_internal(ip) and self.exists(ip) \
                    and fold(ip) is not None:
                node(ip)

        found = self.findings.marked(now - window_s)
        for f in found:                    # a host that writes unusual logs is shown even without traffic
            ip = f["ip"]
            if ip and (ip in nodes or (internal(ip) and fold(ip) is not None)):
                n = node(ip)
                if f["type"] == PROBLEM:
                    n["probs"] = n.get("probs", 0) + 1
                    if n["name"] == ip:
                        n["name"] = f["name"]
                    if int(f["severity"] or 0) > int(n.get("prob", {}).get("severity", -1)):
                        n["prob"] = {"severity": int(f["severity"] or 0), "text": f["text"]}
                    continue
                n["finds"] = n.get("finds", 0) + 1
                n.setdefault("find", {k: f[k] for k in ("type", "text", "sample")})

        if self.rdns:
            cfg = self.s["rdns"]
            attackers = {a["src"] for a in alarms}
            for n in nodes.values():
                ip = n["ip"]
                if n.get("agg") or is_node(ip):
                    continue
                inside = internal(ip)
                if inside and not (cfg.get("internal") and n["name"] == ip):
                    continue
                if ip in attackers and not cfg.get("attackers"):
                    continue
                self.rdns.want(ip, n["bytes"])
                n["rdns"] = self.rdns.name(ip)
                if inside and n["rdns"] and n["name"] == ip:
                    n["name"] = n["rdns"]

        for n in nodes.values():
            p = vm_platform(n.get("mac", ""))
            if p:
                n["vm"] = p
        hvs = self.hypervisors()
        hyper = []
        if hvs:
            on = {ip: self.runs_on(ip) for ip, n in nodes.items() if not n.get("agg")}
            for ip, ro in on.items():
                if ro:
                    nodes[ip]["runs_on"] = self.name_of(ro)
            for hv in sorted(hvs):
                vms = [ip for ip, ro in on.items() if ro == hv]
                plats = [vm_platform((self.hosts.get(ip) or {}).get("mac", "")) for ip in vms]
                plats = [p for p in plats if p]
                plat = max(set(plats), key=plats.count) if plats else ""
                hyper.append({"id": hv, "name": self.name_of(hv), "platform": plat, "vms": len(vms)})
                if hv in nodes:
                    nodes[hv]["hv"] = len(vms)
                    nodes[hv]["hv_platform"] = plat

        groups = {}
        for n in nodes.values():
            if n["g"] not in groups:
                gid, glabel, internal = self.s.group_of(n["ip"]) if n["ip"] != INTERNET_OTHER else ("net", "Internet", False)
                groups[n["g"]] = {"id": n["g"], "label": glabel, "internet": not internal, "site": self.s.site_of_group(n["g"]) if internal else ""}
            # during the first minutes after installation every host is "new"; do not mark them
            n["new"] = bool(n["first_seen"] and n["first_seen"] >= now - new_min * 60 and n["first_seen"] > self.installed + new_min * 60)
            n["first_ago_min"] = int((now - n["first_seen"]) / 60) if n["first_seen"] else None

        out_edges = []
        for e in edges.values():
            out_edges.append({"a": e["a"], "b": e["b"], "ports": {str(k): v for k, v in e["ports"].items()},
                              "bytes": {str(k): v for k, v in e["bytes"].items()}, "protos": {str(k): sorted(v) for k, v in e.get("protos", {}).items()}, "signs": round(e.get("signs", 0), 3), "attack": e["attack"],
                              "attacker": e["attacker"], "lvl": e.get("lvl", 0), "mon": bool(e.get("mon")), "age_min": max(0, int((now - e["last"]) / 60)),
                              "unusual": sorted(e.get("unusual", ()))})
        return {"now": now, "window_min": window_s // 60, "site": self.s["site"].get("name", ""), "inet": inet,
                "groups": sorted(groups.values(), key=lambda g: (g["internet"], g["id"])),
                "nodes": list(nodes.values()), "edges": out_edges,
                "alarms": [a for a in alarms if a["active"]], "findings": [f for f in found if f["type"] != PROBLEM][:50],
                "zabbix": sorted((f for f in found if f["type"] == PROBLEM), key=lambda f: (-int(f["severity"] or 0), -f["first"]))[:100], "admin": sorted(admin.values(), key=lambda x: -x["last"])[:50],
                "baseline": self.baseline.status(now), "routing": self.routing(groups), "primary": self.primary(groups),
                "nets_key": json.dumps(self.s["networks"] or [], sort_keys=True), "hypervisors": hyper}

    def host(self, ip: str, window_min: int, now: int | None = None) -> dict:
        now = now or int(time.time())
        window_s = max(60, min(window_min * 60, self.store.span("c")))
        since = now - window_s
        gid, glabel, internal = self.s.group_of(ip)
        h = self.hosts.get(ip) or {}

        # series: the archive that covers the window, topped up with finer data that is not rolled up yet
        step = self.store.step("a") if window_s <= self.store.span("a") else (self.store.step("b") if window_s <= self.store.span("b") else self.store.step("c"))
        raw = defaultdict(lambda: [0, 0, 0.0])
        minute_bytes: dict[int, int] = defaultdict(int)
        c_end = b_end = since
        if step == self.store.step("c"):
            for ts, hip, conns, bo, bi, peak, _, _ in self.store.rows_c(since):
                c_end = max(c_end, ts + step)
                if hip == ip:
                    r = raw[ts]
                    r[0] += conns
                    r[1] += bo + bi
                    r[2] = max(r[2], peak)
        if step >= self.store.step("b"):
            sb = self.store.step("b")
            for ts, s, d, conns, b, peak, _ in self.store.rows_b(c_end):
                b_end = max(b_end, ts + sb)
                if ip in (s, d):
                    r = raw[ts - ts % step]
                    r[0] += conns
                    r[1] += b
                    r[2] = max(r[2], peak)
            b_end = max(b_end, c_end)
        else:
            b_end = since
        sa = self.store.step("a")
        for ts, s, d, port, _, conns, b in self.store.rows_a(max(since, b_end)):
            if ip in (s, d):
                r = raw[ts - ts % step]
                r[0] += conns
                r[1] += b
                minute_bytes[ts] += b
        for (s, d, port, _), (conns, b) in self.live.items():
            if ip in (s, d):
                r = raw[self.live_ts - self.live_ts % step]
                r[0] += conns
                r[1] += b
                minute_bytes[self.live_ts] += b
        for ts, b in minute_bytes.items():
            r = raw[ts - ts % step]
            r[2] = max(r[2], b * 8 / sa)
        first = since - since % step
        series = []
        for ts in range(first, now + 1, step):
            r = raw.get(ts)
            series.append({"ts": ts, "conns": r[0] if r else None, "bps": (r[1] * 8 / step) if r else None, "peak": r[2] if r else None})

        # peers and ports
        peers: dict[str, dict] = {}
        ports: dict[int, int] = defaultdict(int)
        protos: dict[tuple, set] = {}
        by_port: dict[int, set] = defaultdict(set)
        signs = [(src, svc, SIGN_INS, n, 0, last) for svc, src, n, last, _ in self.store.sign_ins(since) if ip in (svc, src)]
        for s, d, port, conns, b, last in self._pairs(window_s, now, protos) + signs:
            if ip not in (s, d):
                continue
            other, out_dir = (d, True) if s == ip else (s, False)
            p = peers.setdefault(other, {"ip": other, "name": self.name_of(other), "group": self.s.group_of(other)[1],
                                         "out": False, "in": False, "ports": defaultdict(int), "conns": 0, "bytes": 0, "last": 0})
            p["out" if out_dir else "in"] = True
            seen = protos.get((s, d, port), ())
            p.setdefault("protos", defaultdict(set))[port].update(seen)
            by_port[port].update(seen)
            p["ports"][port] += conns
            p["conns"] += conns
            p["bytes"] += b
            p["last"] = max(p["last"], last)
            if port >= 0:
                ports[port] += conns
                if not is_node(d) and self.baseline.enabled() and self.baseline.is_new(self.baseline.key(s, d, port), now):
                    p["unusual"] = True
        alarms = [a for a in self.alarms_view(now - 24 * 3600, include_dismissed=True, now=now) if a["src"] == ip or ip in a["targets"]]
        # marked in the peer list: only while the alarm lasts, and only the other side of an attack on or by this
        # host - not fellow targets of the same scan, not alarms that are over or dismissed
        open_alarms = [a for a in alarms if a["live"] and not a["detail"].get("dismissed")]
        attackers_now = {a["src"] for a in open_alarms if a["src"] != ip}
        attacked_now = {x for a in open_alarms if a["src"] == ip for x in a["targets"]} - {ip}
        peer_list = []
        # an attacker moves little data: list it first, or it would drop out of the 50 busiest
        for p in sorted(peers.values(), key=lambda x: (x["ip"] not in attackers_now, x["ip"] not in attacked_now, -x["bytes"]))[:50]:
            top = sorted(p["ports"].items(), key=lambda x: -x[1])[:4]
            peer_list.append({"ip": p["ip"], "name": p["name"], "group": p["group"],
                              "dir": "both" if p["in"] and p["out"] else ("outbound" if p["out"] else "inbound"),
                              "ports": [k for k, _ in top if k >= 0], "protos": {str(k): sorted(p["protos"][k]) for k, _ in top if k >= 0}, "conns": p["conns"], "bytes": p["bytes"],
                              "bps": p["bytes"] * 8 / window_s, "last": p["last"], "bad": "attacker" if p["ip"] in attackers_now else "attacked" if p["ip"] in attacked_now else "",
                              "unusual": bool(p.get("unusual"))})
        rd = None
        if self.rdns:
            cfg = self.s["rdns"]
            attackers = {a["src"] for a in alarms if a["src"] != ip}
            if not is_node(ip) and (internal is False or cfg.get("internal")):
                self.rdns.want(ip, 1e18)
            for i, p in enumerate(peer_list):
                ext = not self.s.is_internal(p["ip"])
                if (ext or cfg.get("internal")) and (p["ip"] not in attackers or cfg.get("attackers")):
                    self.rdns.want(p["ip"], 1e17 - i)
                p["rdns"] = self.rdns.name(p["ip"])
            rd = self.rdns.info(ip)
        total_conns = sum(p["conns"] for p in peers.values())
        total_bytes = sum(p["bytes"] for p in peers.values())
        peak = max([x["peak"] or x["bps"] or 0 for x in series] + [0])
        fails = [e for e in self.store.events_for(ip, now - 2 * 3600, 500) if e["kind"] == "login_fail" and e["ip"] == ip]
        # an alarm is noted once with the attacker and once with each target: its own page needs only the first
        events = [e for e in self.store.events_for(ip, now - 24 * 3600, 500) if not (e["kind"] == "alarm" and e["peer"] == ip and e["ip"] != ip)][:100]
        restarts = self.store.restarts(since)
        return {
            "now": now, "window_min": window_s // 60, "step_s": step, "findings": self.findings.for_host(ip),
            "tenant": self.m365.page(ip.partition(":")[2], window_s, now) if is_node(ip) and ":" in ip else None,
            "host": {"ip": ip, "name": self.name_of(ip), "mac": h.get("mac", ""), "group": glabel, "internal": internal,
                     "role": self.s.role(ip), "ignored": ip in (self.s["flows"]["ignore_hosts"] or []), "rdns": rd,
                     "runs_on": self.name_of(self.runs_on(ip)) if self.runs_on(ip) else "",
                     "vm": vm_platform(h.get("mac", "")),
                     "vm_manual": ip in (self.s.data.get("vms") or {}),
                     "hypervisor": ip in self.hypervisors(),
                     "fixed_name": (self.s["hosts"] or {}).get(ip, ""),
                     "first_seen": h.get("first_seen"), "first_via": h.get("first_via", ""), "last_seen": h.get("last_seen")},
            "kpis": {"conns": total_conns, "bytes": total_bytes, "bps_avg": total_bytes * 8 / window_s, "bps_peak": peak,
                     "peers": len(peers), "ports": len(ports), "top_ports": [k for k, _ in sorted(ports.items(), key=lambda x: -x[1])[:4]],
                     "failed_logins_2h": len(fails), "alarms": len(alarms),
                     "alarm_sources": len({a["src"] for a in alarms if a["src"] != ip})},
            "series": series, "restarts": restarts,
            "attack_spans": [{"start": a["start"], "end": a["last"], "title": a["title"]} for a in alarms if a["last"] >= since],
            "peers": peer_list,
            "ports": [{"port": k, "conns": v, "protos": sorted(by_port[k])} for k, v in sorted(ports.items(), key=lambda x: -x[1])[:10]],
            "problems": alarms,
            "events": events,
        }

    def learned(self, ip: str, q: str = "", now: int | None = None) -> dict:
        """What aunox has learned about one host, the unusual first."""
        now, bl, q, rows = now or int(time.time()), self.baseline, q.strip().lower(), []
        for k, r in list(bl.rows.items()):
            if ip not in k[:2]:
                continue
            out = k[0] == ip
            other = k[1] if out else k[0]
            name = "Internet" if other == BASE_INET else self.name_of(other)
            if q and q not in name.lower() and q not in other and q != str(k[2]):
                continue
            rows.append({"src": k[0], "dst": k[1], "port": k[2], "out": out, "other": other, "name": name, "first": r[0], "last": r[1],
                         "days": r[2], "conns": r[4], "marked": r[5], "new": bl.is_new(k, now), "admin": bl.is_admin(k)})
        rows.sort(key=lambda x: (not x["new"], not (x["new"] and x["admin"]), -x["last"]))
        return {"now": now, "learning": bl.learning(now), "total": len(rows), "rows": rows[:200],
                "regular": self.regular.for_host(ip), "regular_learning": self.regular.learning(now)}

    def health(self, now: int | None = None) -> dict:
        now = now or int(time.time())
        return {"version": _version(), "now": now, "started": self.started, "flow_engine": self.engine_name,
                "configured": self.s.configured, "heard": dict(self.heard), "feeds": {k: f.view(now) for k, f in self.feeds.items()},
                "hosts": len(self.hosts), "live_rows": len(self.live), "alarms_active": len(self.alarms),
                "baseline": self.baseline.status(now), "regular": {"learning": self.regular.learning(now), "known": len(self.regular.rows)},
                "routers": [{"id": k, **v} for k, v in self.exporters.items()],
                "rdns": {"cached": len(self.rdns.cache), "queued": len(self.rdns.wanted), "lookups": self.rdns.done} if self.rdns else None,
                "store": self.store.stats(),
                "archives": {k: {"step_s": self.store.step(k), "span_s": self.store.span(k)} for k in ("a", "b", "c")}}

    def proposed_networks(self) -> list[dict]:
        """Internal /24s seen so far that have no name yet."""
        known = {str(n.get("cidr")) for n in self.s["networks"] or []}
        seen: dict[str, int] = defaultdict(int)
        for ip in self.hosts:
            gid, _, internal = self.s.group_of(ip)
            if internal and gid not in known and "/" in gid:
                seen[gid] += 1
        return [{"cidr": k, "hosts": v} for k, v in sorted(seen.items())]


def _version() -> str:
    from . import __version__
    return __version__

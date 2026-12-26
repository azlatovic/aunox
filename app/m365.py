"""Microsoft 365 sign-ins, as cloudlogs2gelf delivers them through Graylog (log_source: m365).

They differ from every other log: they come minutes late, in batches and out of order, and a whole office shares one
public address. So the rules here work on the time of the event, not of its arrival, and with limits of their own.
user, user_agent and the like can be written by an attacker: they are only ever compared and shown, never interpreted.
"""

from __future__ import annotations

import ipaddress
import json
import re
from collections import defaultdict
from dataclasses import dataclass, field as dfield
from datetime import datetime, timezone
from functools import lru_cache

HOST = "m365"                   # "m365:<tenant id>" stands in for an address: the service has none of its own
NAME = "Microsoft 365"
PORT = -2                       # stands in for a port in the lines of the graph: sign-ins, not traffic
# failures that are about the password or the account; others (consent, an app not assigned ...) are only listed
PASSWORD_FAILS = {"50126", "50034", "50053", "50055", "50056", "50057", "50064"}
# the password was right, a second factor was asked for
PASSWORD_OK = {"50072", "50074", "50076", "50079"}
RULES = ("failed_logins", "password_spraying", "account_attack")
KNOWN_DAYS = 30
MAX_TRIES = 50000


@dataclass(slots=True)
class SignIn:
    ts: int
    src: str
    user: str
    tenant: str                 # id
    tenant_name: str
    outcome: str                # success | failure | interrupted | "" (a message of the collector)
    code: str = ""
    reason: str = ""
    backfill: bool = False
    key: tuple = ()
    known: bool = False         # this user signed in from here before
    counted: set = dfield(default_factory=set)       # rules that have used it as evidence

    @property
    def guess(self) -> bool:
        return self.outcome == "failure" and (not self.code or self.code in PASSWORD_FAILS)

    @property
    def right_password(self) -> bool:
        return self.outcome == "success" or (self.outcome == "interrupted" and self.code in PASSWORD_OK)


def _get(msg: dict, name: str) -> str:
    v = msg.get("_" + name)
    if v is None:
        v = msg.get(name)
    return "" if v is None else str(v).strip()


def _time(text: str) -> int:
    try:
        t = datetime.fromisoformat(text.replace("Z", "+00:00"))
        return int((t if t.tzinfo else t.replace(tzinfo=timezone.utc)).timestamp())
    except ValueError:
        return 0


def node(tid: str) -> str:
    return f"{HOST}:{tid}"


def is_node(ip: str) -> bool:
    return ip == HOST or ip.startswith(HOST + ":")          # "m365" alone: 0.8.0 and 0.8.1 had one for all


def is_m365(msg: dict) -> bool:
    return _get(msg, "log_source").lower() == "m365"


def sign_in(msg: dict, now: int) -> SignIn | None:
    group = _get(msg, "event_group")
    tid = re.sub(r"[^a-z0-9.-]+", "-", (_get(msg, "tenant_id") or _get(msg, "tenant")).lower())[:64]
    if group not in ("signin", "collector") or not tid:
        return None
    try:
        src = str(ipaddress.ip_address(_get(msg, "src_ip")))
    except ValueError:
        src = ""
    user = _get(msg, "user").lower()[:120]
    if user == "not available":
        user = ""
    raw, outcome = _get(msg, "event_time"), _get(msg, "outcome").lower()
    code = _get(msg, "error_number").split(".")[0]
    return SignIn(ts=min(_time(raw) or now, now), src=src, user=user, tenant=tid, tenant_name=_get(msg, "tenant")[:60] or tid,
                  outcome=outcome if group == "signin" else "", code=code, reason=_get(msg, "logon_error")[:80],
                  backfill=_get(msg, "backfill").lower() == "yes",
                  key=(tid, _get(msg, "event_id"), raw, _get(msg, "operation"), code, user, src))


@lru_cache(maxsize=20000)
def place(ip: str) -> str:
    """Where somebody signs in from. IPv6 devices change their address all the time, but keep the network."""
    if ":" in ip:
        return str(ipaddress.ip_network(f"{ip}/64", strict=False))
    return ip


class M365:
    def __init__(self, engine) -> None:
        self.e = engine
        self.s = engine.s
        self.tries: list[SignIn] = []
        self.wrong: dict[tuple, list] = {}              # (tenant|user, place) -> [wrong passwords, last one]
        self.pending: list[SignIn] = []                 # successful sign-ins to learn from
        self.dirty: set[str] = set()                    # addresses with something new since the last look
        self.changed = False
        saved = {}
        try:
            saved = json.loads(engine.store.meta_get("m365", "{}") or "{}")
        except ValueError:
            pass
        self.tenants: dict[str, dict] = saved.get("tenants", {})              # id -> {"name", "last"}
        self.places: dict[str, dict[str, int]] = saved.get("places", {})      # "tenant|user" -> {place: last sign-in}
        self.blocked: dict[str, int] = saved.get("blocked", {})               # "tenant|place" -> since when it is "not ours"
        self._index()

    def _index(self) -> None:
        self.people: dict[tuple, set] = defaultdict(set)                      # (tenant, place) -> users
        for k, ps in self.places.items():
            t, u = k.split("|", 1)
            for p in ps:
                self.people[(t, p)].add(u)
        self._offices()

    def _offices(self) -> None:
        need, self.offices = int(self.s["m365"]["office_users"]), defaultdict(list)       # place -> tenants
        for (t, p), us in self.people.items():
            if len(us) >= need:
                self.offices[p].append(t)

    # ---- names ----------------------------------------------------------
    def name(self, ip: str) -> str:
        tid = ip.partition(":")[2]
        return f"{NAME} · {self.site(tid)}" if tid else NAME

    def office_name(self, ip: str) -> str:
        """ "Company (office)" for a learned public address, "" for any other."""
        if not self.offices:
            return ""
        try:
            tids = self.offices.get(place(ip))
        except ValueError:
            return ""
        return " / ".join(sorted({self.site(t) for t in tids})) + " (office)" if tids else ""

    # ---- tenants --------------------------------------------------------
    def site(self, tid: str) -> str:
        """The site a tenant belongs to: chosen in Objects, else the site of the same name, else a company of its own."""
        link = (self.s.data.get("tenants") or {}).get(tid)
        if link:
            return str(link)
        name = (self.tenants.get(tid) or {}).get("name") or tid
        return next((x for x in self.s.sites() if x.casefold() == name.casefold()), name)

    def tenant_name(self, tid: str) -> str:
        return (self.tenants.get(tid) or {}).get("name") or tid

    def view(self) -> list[dict]:
        links = self.s.data.get("tenants") or {}
        last: dict[tuple, int] = {}
        for k, ps in self.places.items():
            t = k.split("|", 1)[0]
            for p, ts in ps.items():
                last[(t, p)] = max(last.get((t, p), 0), ts)
        def places(t):       # the busiest first; the rest are single homes and phones
            ps = [{"place": p, "users": len(us), "who": sorted(us)[:5], "last": last.get((t, p), 0), "office": t in self.offices.get(p, ())}
                  for (x, p), us in self.people.items() if x == t and us]
            return sorted(ps, key=lambda x: (-x["users"], -x["last"]))[:500]
        return sorted(({"id": t, "node": node(t), "name": v["name"], "last": v["last"], "link": links.get(t, ""), "site": self.site(t),
                        "n": v.get("n") or {}, "since": v.get("since", 0), "places": places(t),
                        "blocked": sorted(k.split("|", 1)[1] for k in self.blocked if k.split("|", 1)[0] == t)}
                       for t, v in self.tenants.items()), key=lambda x: x["name"].casefold())

    def page(self, tid: str, window_s: int, now: int) -> dict:
        """What there is to say about a tenant. Its traffic is not: aunox only knows it from the sign-ins in the logs."""
        since = now - window_s
        step = 300 if window_s <= 3600 else 1200 if window_s <= 8 * 3600 else 3600
        first = since - since % step
        series = {ts: [0, 0, 0] for ts in range(first, now + 1, step)}
        col = {"login_ok": 0, "login_fail": 1}          # the rest is unfinished
        places: dict[str, dict] = {}
        users: dict[str, dict] = {}
        total = [0, 0, 0]
        for ts, kind, src, user in self.e.store.sign_in_rows(node(tid), since):
            i = col.get(kind, 2)
            total[i] += 1
            if ts - ts % step in series:
                series[ts - ts % step][i] += 1
            for group, key, other in ((places, src, user), (users, user, src)):
                if key:
                    r = group.setdefault(key, {"n": [0, 0, 0], "last": 0, "with": set()})
                    r["n"][i] += 1
                    r["last"] = max(r["last"], ts)
                    if other:
                        r["with"].add(other)
        def kind_of(ip: str) -> str:
            if f"{tid}|{place(ip)}" in self.blocked:
                return "blocked"
            return "office" if self.office(tid, ip) else "learned" if self.people.get((tid, place(ip))) else "unknown"
        ps = [{"ip": ip, "name": self.e.name_of(ip), "kind": kind_of(ip), "n": r["n"], "last": r["last"],
               "users": len(r["with"]), "who": sorted(r["with"])[:3]} for ip, r in places.items()]
        us = [{"user": u, "n": r["n"], "last": r["last"], "places": len(r["with"])} for u, r in users.items()]
        t = self.tenants.get(tid) or {}
        return {"n": total, "users_n": len(users), "places_n": len(places),
                "unknown_n": sum(p["kind"] in ("unknown", "blocked") for p in ps), "last": t.get("last", 0),
                "silent": bool(t) and now - t.get("last", 0) > 1200,       # the collector reports every 5 minutes
                "step_s": step, "series": [{"ts": ts, "n": n} for ts, n in series.items()],
                "places": sorted(ps, key=lambda p: (p["kind"] not in ("unknown", "blocked") or not p["n"][1], -p["n"][1], -sum(p["n"])))[:50],
                "users": sorted(us, key=lambda u: (-u["n"][1], -sum(u["n"])))[:20]}

    def set_ours(self, tid: str, p: str, ours: bool) -> None:
        """An address that must not be learned (an attacker's), or may be learned again."""
        if ours:
            self.blocked.pop(f"{tid}|{p}", None)
        else:
            self.blocked[f"{tid}|{p}"] = 1
            for k, ps in self.places.items():
                if k.split("|", 1)[0] == tid:
                    ps.pop(p, None)
        self._index()
        self.changed = True

    def office(self, tid: str, src: str) -> bool:
        """An address many people of the company sign in from, or one named in Objects -> Networks."""
        return self.s.is_internal(src) or len(self.people.get((tid, place(src)), ())) >= int(self.s["m365"]["office_users"])

    # ---- intake ---------------------------------------------------------
    def add(self, x: SignIn, now: int) -> None:
        t = self.tenants.get(x.tenant)
        if t is None or t["name"] != x.tenant_name:
            self.changed = True
        t = self.tenants.setdefault(x.tenant, {})
        t.update(name=x.tenant_name, last=now)
        self.changed = True
        if not x.outcome:
            return
        n = t.setdefault("n", {})                       # to compare with Graylog: UDP does not say what got lost
        t.setdefault("since", now)
        self.changed = True
        if not self.e.store.first_time("|".join(x.key), now):
            n["repeated"] = n.get("repeated", 0) + 1
            return
        what = x.outcome if x.outcome in ("success", "failure", "interrupted") else "other"
        n[what] = n.get(what, 0) + 1
        if x.backfill:
            n["backfill"] = n.get("backfill", 0) + 1
        old = x.ts < now - int(self.s["m365"]["late_hours"]) * 3600
        where = f" from {self.e.name_of(x.src)}" if x.src else ""
        what = {"success": "Successful", "failure": "Failed"}.get(x.outcome, "Unfinished")
        why = f" ({x.reason or x.code})" if x.outcome != "success" and (x.reason or x.code) else ""
        self.e.store.add_event(x.ts, {"success": "login_ok", "failure": "login_fail"}.get(x.outcome, "login"), node(x.tenant), x.src,
                               f"{what} {NAME} sign-in" + (f" of {x.user}" if x.user else "") + where + f" [{x.tenant_name}]{why}",
                               {"user": x.user, "method": NAME, "tenant": x.tenant_name, "code": x.code})
        if not x.src:
            return
        who, p = f"{x.tenant}|{x.user}", place(x.src)
        x.known = p in self.places.get(who, {})
        if x.guess:
            w = self.wrong.setdefault((who, p), [0, 0])
            w[0], w[1] = w[0] + 1, max(w[1], x.ts)
        # an ordinary sign-in from a usual place says nothing, and there are thousands of them
        if not old and not x.backfill and (x.guess or (x.right_password and not x.known)):
            self.tries.append(x)
            self.dirty.add(p)
        if x.outcome == "success" and x.user and x.ts >= now - KNOWN_DAYS * 86400:
            self.pending.append(x)

    def learn(self) -> None:
        """Usual places, learned after the rules have looked: also after a typing error or two, but not from an
        address with an alarm. A guessed password is no proof of home."""
        for x in self.pending:
            who, p = f"{x.tenant}|{x.user}", place(x.src)
            if f"{x.tenant}|{p}" in self.blocked:
                continue
            if p not in self.places.get(who, {}) and (self.wrong.get((who, p), (0,))[0] >= 5 or
                                                      any((r, x.src) in self.e.alarms for r in RULES)):
                continue
            mine = self.places.setdefault(who, {})
            mine[p] = max(mine.get(p, 0), x.ts)
            if len(mine) > 20:
                del mine[min(mine, key=mine.get)]
            self.people[(x.tenant, p)].add(x.user)
            self.changed = True
        if self.pending:
            self._offices()
        self.pending = []

    def unlearn(self, who: str, p: str) -> None:
        if self.places.get(who, {}).pop(p, None):
            self.people[(who.split("|", 1)[0], p)].discard(who.split("|", 1)[1])
            self._offices()
            self.changed = True

    def save(self, now: int) -> None:
        self.wrong = {k: w for k, w in self.wrong.items() if w[1] >= now - 90000}
        if self.changed:
            cut = now - KNOWN_DAYS * 86400
            self.places = {k: v for k, v in ((k, {p: t for p, t in ps.items() if t >= cut}) for k, ps in self.places.items()) if v}
            self._index()
            self.e.store.meta_set("m365", json.dumps({"tenants": self.tenants, "places": self.places, "blocked": self.blocked}))
            self.changed = False

    # ---- rules ----------------------------------------------------------
    def run(self, now: int, ignore: set) -> None:
        if self.dirty:
            self.check(now, ignore)
        self.learn()

    def check(self, now: int, ignore: set) -> None:
        cfg = self.s["m365"]
        keep = now - int(cfg["late_hours"]) * 3600 - 3600
        self.tries = sorted((x for x in self.tries if x.ts >= keep), key=lambda x: x.ts)[-MAX_TRIES:]
        dirty, self.dirty = self.dirty, set()
        by_src: dict[tuple, list[SignIn]] = defaultdict(list)
        by_user: dict[tuple, list[SignIn]] = defaultdict(list)
        for x in self.tries:
            if x.src in ignore:
                continue
            p = place(x.src)
            if p in dirty:
                by_src[(x.tenant, p)].append(x)
            if x.guess and x.user:
                by_user[(x.tenant, x.user)].append(x)

        for (tid, p), xs in by_src.items():
            wrong = [x for x in xs if x.guess]
            if not wrong:
                continue
            # an office, or somebody at a usual place: more likely an old password saved in a phone than a guess
            f = int(cfg["office_factor"]) if self.office(tid, wrong[-1].src) or all(x.known for x in wrong) else 1
            c = cfg["failed_logins"]
            self.report("failed_logins", tid, windows(wrong, c["window_s"], lambda w: len(w) >= c["count"] * f), now)
            c = cfg["password_spraying"]
            hit = windows(wrong, c["window_s"], lambda w: len({x.user for x in w if x.user}) >= c["users"] * f)
            c = cfg["slow_spraying"]                # a few accounts an hour, all day long
            if f == 1 and not hit:
                hit = windows(wrong, c["window_s"], lambda w: len({x.user for x in w if x.user}) >= c["users"])
            self.report("password_spraying", tid, hit, now)

        c = cfg["account_attack"]
        for (tid, user), xs in by_user.items():
            if not any(place(x.src) in dirty for x in xs):
                continue
            xs = [x for x in xs if not x.known and not self.office(tid, x.src)]
            hit = windows(xs, c["window_s"], lambda w: len({place(x.src) for x in w}) >= c["sources"])
            srcs = list(dict.fromkeys(x.src for x in reversed(hit)))
            info = {"account": user, "account_key": f"{user}|{tid}", "sources": len({place(x) for x in srcs}), "from": srcs[:20]}
            for src in srcs[:30]:
                self.report("account_attack", tid, [x for x in hit if x.src == src], now, info)

        for (tid, p), xs in by_src.items():
            self.guessed(tid, xs, now)

    def report(self, rule: str, tid: str, xs: list[SignIn], now: int, info: dict | None = None) -> None:
        xs = [x for x in xs if rule not in x.counted]
        by: dict[str, list[SignIn]] = defaultdict(list)
        for x in xs:
            x.counted.add(rule)
            by[x.src].append(x)
        for src, ys in by.items():
            a = self.e.alarms.get((rule, src))
            sites = [v for v in str((a or {"detail": {}})["detail"].get("site") or "").split(", ") if v]
            if self.site(tid) not in sites:
                sites.append(self.site(tid))
            last = max(y.ts for y in ys)
            if a:
                last = max(last, a["detail"].get("event_last", 0))
            self.e._evidence(rule, src, now, [(y.ts, node(tid), 1, {"user": y.user}) for y in ys],
                             {**(info or {}), "site": ", ".join(sites), "event_last": last}, late=True)

    def guessed(self, tid: str, xs: list[SignIn], now: int) -> None:
        """After an attack the right password from the same address, for an account that was tried."""
        for ok in xs:
            if not ok.right_password or ok.known or self.office(tid, ok.src):
                continue
            if not any(w.guess and w.user == ok.user and w.ts <= ok.ts and w.counted for w in xs):
                continue
            for rule in RULES:
                a = self.e.reopen(rule, ok.src, now)
                if a and "event_last" in a["detail"]:
                    self.unlearn(f"{tid}|{ok.user}", place(ok.src))
                    a["detail"]["event_last"] = max(a["detail"]["event_last"], ok.ts)
                    self.e.raise_level(a, 4, "guessed" if ok.outcome == "success" else "guessed_mfa", now)


def windows(xs: list[SignIn], length: int, enough) -> list[SignIn]:
    """Everything inside a stretch of that length for which enough() holds. xs is in order of time."""
    out: dict[int, SignIn] = {}
    lo = 0
    for hi in range(len(xs)):
        while xs[lo].ts < xs[hi].ts - length:
            lo += 1
        w = xs[lo:hi + 1][-500:]
        if enough(w):
            for x in w:
                out[id(x)] = x
    return sorted(out.values(), key=lambda x: x.ts)

import time
from datetime import datetime, timezone

from app.engine import Engine
from app.ingest import handle_event

from test_core import env  # noqa: F401  (fixture)

T = 1_700_000_000
BAD = "203.0.113.66"


def msg(ts, user="ana@example.com", ip=BAD, out="failure", code="50126", tid="t-1", tenant="Alfa", **kw):
    m = {"_log_source": "m365", "_event_group": "signin", "_event_id": f"{ts}{user}{ip}{code}", "_operation": "UserLoginFailed",
         "_event_time": datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "_tenant": tenant, "_tenant_id": tid,
         "_user": user, "_src_ip": ip, "_outcome": out, "_error_number": code, "host": tenant, "message": "x"}
    if out == "success":
        m["_error_number"] = "0"
    return {**m, **{"_" + k: v for k, v in kw.items()}}


def feed(eng, now, *msgs):
    for m in msgs:
        handle_event(eng, m, now)
    eng.run_rules(now)


def rules(eng):
    return {(a["rule"], a["src"]) for a in eng.alarms.values()}


def test_rules_count_by_event_time(env):
    _, _, eng = env
    # ten wrong passwords over five hours, delivered in one batch: nothing happened
    feed(eng, T, *[msg(T - 18000 + i * 1800) for i in range(10)])
    assert not eng.alarms
    # ten within five minutes, delivered late, twice and out of order
    ms = [msg(T - 3600 + i * 30, ip="203.0.113.7") for i in (5, 3, 9, 1, 0, 2, 4, 8, 7, 6)]
    feed(eng, T, *ms[:5])
    feed(eng, T + 5, *ms, *ms)
    a = eng.alarms[("failed_logins", "203.0.113.7")]
    assert a["count"] == 10 and a["start"] == T - 3600 and a["targets"] == {"m365:t-1": 10} and a["detail"]["site"] == "Alfa"
    g = eng.graph(60, now=T + 6)
    assert next(n for n in g["nodes"] if n["ip"] == "m365:t-1")["name"] == "Microsoft 365 · Alfa"
    assert any({e["a"], e["b"]} == {"m365:t-1", "203.0.113.7"} and e["attack"] for e in g["edges"])
    eng.run_rules(T + 700)
    assert not eng.alarms and eng.recent_alarms[-1]["last"] == T - 3600 + 270


def test_old_and_backfilled_events_raise_nothing(env):
    _, _, eng = env
    feed(eng, T, *[msg(T - 90000 + i) for i in range(20)], *[msg(T - 60 + i, backfill="yes") for i in range(20)])
    assert not eng.alarms
    assert len(eng.host("m365:t-1", 60, now=T)["events"]) > 1


def test_guessed_password(env):
    _, _, eng = env
    tries = [msg(T - 600 + i * 20) for i in range(10)]
    # the right password may even arrive before the wrong ones
    feed(eng, T, msg(T - 300, out="interrupted", code="50074"), *tries)
    a = eng.alarms[("failed_logins", BAD)]
    assert (a["detail"]["level"], a["detail"]["why"]) == (4, "guessed_mfa")
    feed(eng, T + 60, msg(T + 30, out="success"))
    assert a["detail"]["why"] == "guessed" and not eng.m365.places
    v = eng.alarms_view(0, now=T + 61)[0]
    assert "T1078" in [m["id"] for m in v["mitre"]]


def test_guessed_after_the_alarm_has_closed(env):
    _, _, eng = env
    feed(eng, T, *[msg(T - 600 + i * 20) for i in range(10)])
    eng.run_rules(T + 700)
    assert not eng.alarms
    feed(eng, T + 5000, msg(T + 4900, user="bob@example.com", out="success"))       # somebody else, never tried
    assert not eng.alarms
    feed(eng, T + 5010, msg(T + 4910, out="success"))
    assert eng.alarms[("failed_logins", BAD)]["detail"]["level"] == 4


def test_people_at_their_usual_places(env):
    s, store, eng = env
    home, office = "198.51.100.5", "198.51.100.99"
    feed(eng, T, msg(T - 100, ip=home, out="success"), *[msg(T - 90 + i, user=f"u{i}@example.com", ip=office, out="success") for i in range(3)])
    # an old password in a phone at home, then the new one: no alarm; four times as much is one, but not a guess
    feed(eng, T + 900, *[msg(T + 300 + i, ip=home) for i in range(12)], msg(T + 400, ip=home, out="success"))
    assert not eng.alarms
    feed(eng, T + 910, *[msg(T + 600 + i, ip=home) for i in range(12)], msg(T + 700, ip=home, out="success"))
    assert eng.alarms[("failed_logins", home)]["detail"].get("level") is None
    # six people at the office are no spraying, six from an unknown address are
    feed(eng, T + 1000, *[msg(T + 950 + i, user=f"x{i}@example.com", ip=office) for i in range(6)])
    assert ("password_spraying", office) not in rules(eng)
    feed(eng, T + 1010, *[msg(T + 950 + i, user=f"x{i}@example.com") for i in range(6)])
    assert ("password_spraying", BAD) in rules(eng)
    eng.m365.save(T + 1011)
    again = Engine(s, store)
    assert again.m365.office("t-1", office) and "ana@example.com" in again.m365.people[("t-1", home)]


def test_slow_spraying_and_other_failures(env):
    _, _, eng = env
    feed(eng, T, *[msg(T - 80000 + i * 9000, user=f"u{i}@example.com") for i in range(7)])
    feed(eng, T, *[msg(T - 100 + i, ip="203.0.113.8", code="65001") for i in range(30)])     # consent, not a password
    assert not eng.alarms
    feed(eng, T + 5, msg(T, user="u9@example.com"))
    assert rules(eng) == {("password_spraying", BAD)}


def test_one_account_from_many_addresses_per_tenant(env):
    _, _, eng = env
    feed(eng, T, *[msg(T - 1000 + i, ip=f"203.0.113.{i}", tid=f"t-{i % 2}", tenant=f"Firm {i % 2}") for i in range(8)])
    assert not eng.alarms                           # four in each company
    feed(eng, T, *[msg(T - 900 + i, ip=f"2001:db8::{i}", tid="t-0", tenant="Firm 0") for i in range(3)])
    a = [x for x in eng.alarms.values()]
    assert {x["rule"] for x in a} == {"account_attack"} and a[0]["detail"]["sources"] == 5      # one IPv6 network is one place


def test_tenants_and_sites(env):
    s, _, eng = env
    s.data["networks"] = [{"cidr": "10.20.1.0/24", "name": "Alfa - LAN"}, {"cidr": "10.30.1.0/24", "name": "Beta - LAN"}]
    s.save()
    feed(eng, T, {"_log_source": "m365", "_event_group": "collector", "_tenant": "ALFA", "_tenant_id": "T-1", "host": "log"},
         msg(T, tid="t-2", tenant="Beta Ltd"), {"_log_source": "m365", "_event_group": "exchange", "_tenant": "Gama", "_tenant_id": "t-3"})
    assert [(v["name"], v["site"]) for v in eng.m365.view()] == [("ALFA", "Alfa"), ("Beta Ltd", "Beta Ltd")]
    s.data["tenants"] = {"t-2": "Beta"}
    assert eng.m365.site("t-2") == "Beta"
    feed(eng, T, msg(T, tid="t-2", tenant="Renamed"))
    assert eng.m365.site("t-2") == "Beta"


def test_speed(env):
    _, _, eng = env
    t0 = time.time()
    feed(eng, T, *[msg(T - 80000 + i, user=f"u{i % 300}@example.com", ip=f"203.0.{i % 40}.9") for i in range(20000)])
    assert time.time() - t0 < 20


def test_an_office_is_learned_although_people_mistype(env):
    _, _, eng = env
    ip = "198.51.100.99"
    for i in range(3):
        u = f"u{i}@example.com"
        feed(eng, T + i, msg(T - 60 + i * 10, user=u, ip=ip), msg(T - 55 + i * 10, user=u, ip=ip, out="success", backfill="yes"))
    assert eng.m365.office("t-1", ip) and not eng.alarms


def test_a_sprayer_does_not_make_itself_an_office(env):
    _, _, eng = env
    us = [f"u{i}@example.com" for i in range(6)]
    feed(eng, T, *[msg(T - 100 + i, user=u) for i, u in enumerate(us)], *[msg(T - 50 + i, user=u, out="success") for i, u in enumerate(us[:4])])
    assert eng.alarms[("password_spraying", BAD)]["detail"]["level"] == 4
    assert not eng.m365.office("t-1", BAD) and not eng.m365.places


def test_a_circle_for_each_tenant(env):
    s, _, eng = env
    office = "198.51.100.99"
    feed(eng, T, *[msg(T - 60 + i, user=f"u{i}@example.com", ip=office, out="success") for i in range(3)],
         *[msg(T - 50 + i, ip=f"198.51.100.{i}", out="success", tid="t-2", tenant="Beta") for i in range(14)])
    g = eng.graph(30, now=T)
    n = {x["ip"]: x for x in g["nodes"]}
    assert n["m365:t-1"]["g"] == "net" and n["m365:t-1"]["site"] == "Alfa" and n["m365:t-1"]["conns"] == 3
    assert n[office]["name"] == "Alfa (office)"
    assert sum("m365:t-2" in (e["a"], e["b"]) for e in g["edges"]) == 10           # the busiest addresses only
    assert not [x for x in eng.graph(30, now=T, inet="hidden")["nodes"] if x["ip"].startswith("m365")]
    h = eng.host("m365:t-1", 60, now=T)
    assert [(p["ip"], p["conns"]) for p in h["peers"]] == [(office, 3)] and h["host"]["name"] == "Microsoft 365 · Alfa"


def test_a_quiet_tenant_stays_on_the_graph(env):
    _, _, eng = env
    feed(eng, T, msg(T - 60, ip="198.51.100.9", out="success"))
    at = lambda later, **k: {x["ip"]: x for x in eng.graph(30, now=T + later, **k)["nodes"]}.get("m365:t-1")
    assert at(0)["conns"] == 1 and "quiet" not in at(0)
    assert at(5 * 3600)["quiet"] == T and at(5 * 3600)["conns"] == 0
    assert at(5 * 3600, inet="hidden") is None and at(8 * 86400) is None


def test_an_address_that_is_not_ours(env):
    s, store, eng = env
    ip = "198.51.100.99"
    ms = [msg(T - 60 + i, user=f"u{i}@example.com", ip=ip, out="success") for i in range(3)]
    feed(eng, T, *ms)
    assert [(p["place"], p["users"], p["office"]) for p in eng.m365.view()[0]["places"]] == [(ip, 3, True)]
    eng.m365.set_ours("t-1", ip, False)
    feed(eng, T + 5, *[msg(T + i, user=f"u{i}@example.com", ip=ip, out="success") for i in range(3)])
    eng.m365.save(T + 6)
    again = Engine(s, store)
    v = again.m365.view()[0]
    assert not v["places"] and v["blocked"] == [ip] and not again.m365.office("t-1", ip)
    again.m365.set_ours("t-1", ip, True)
    feed(again, T + 9, msg(T + 8, ip=ip, out="success"))
    assert again.m365.view()[0]["places"][0]["users"] == 1


def test_counting_what_arrived(env):
    s, store, eng = env
    ms = [msg(T - 60), msg(T - 50, out="success"), msg(T - 40, out="interrupted", code="50074"), msg(T - 400000, backfill="yes")]
    feed(eng, T, *ms, *ms[:2])
    eng.m365.save(T)
    again = Engine(s, store)
    feed(again, T + 300000, *ms)                    # pulled again days later, after a restart
    assert again.m365.view()[0]["n"] == {"failure": 2, "success": 1, "interrupted": 1, "backfill": 1, "repeated": 6}


def test_the_page_of_a_tenant(env):
    _, _, eng = env
    office = "198.51.100.99"
    feed(eng, T, *[msg(T - 60 + i, user=f"u{i}@example.com", ip=office, out="success") for i in range(3)], msg(T - 40),
         msg(T - 7000, user="u1@example.com", ip=office, out="interrupted", code="50074"), msg(T - 60, tid="t-2", tenant="Beta"))
    x = eng.host("m365:t-1", 60, now=T + 30)["tenant"]
    assert x["n"] == [3, 1, 0] and x["users_n"] == 4 and x["places_n"] == 2 and x["unknown_n"] == 1 and not x["silent"]
    assert [(p["ip"], p["kind"], p["n"]) for p in x["places"]] == [(BAD, "unknown", [0, 1, 0]), (office, "office", [3, 0, 0])]
    assert x["users"][0]["user"] == "ana@example.com" and sum(sum(s["n"]) for s in x["series"]) == 4
    assert eng.host("m365:t-1", 1440, now=T + 30)["tenant"]["n"] == [3, 1, 1]
    assert eng.host("m365:t-1", 480, now=T + 3600)["tenant"]["silent"]
    assert eng.host(office, 60, now=T)["tenant"] is None


def test_lines_by_number_of_sign_ins(env):
    _, _, eng = env
    busy = [msg(T - 900 + i, user="boss@example.com", ip="198.51.100.1", out="success") for i in range(40)]
    homes = [msg(T - 800 + i * 3 + k, user=f"h{i}@example.com", ip=f"198.51.100.{10 + i}", out="success") for i in range(12) for k in range(3)]
    spray = [msg(T - 700 + i, user=f"v{i}@example.com", ip="203.0.113.77") for i in range(2)]         # few, but two people
    feed(eng, T, *busy, *homes, *spray)
    g = eng.graph(30, now=T)
    n, e = {x["ip"]: x for x in g["nodes"]}, {x["a"] if x["a"] != "m365:t-1" else x["b"]: x for x in g["edges"]}
    assert e["198.51.100.1"]["signs"] == 1 and e["203.0.113.77"]["signs"] == 0.05 and len(e) == 11
    assert e["198.51.100.1"]["ports"] == {"-2": 40}
    assert n["203.0.113.77"]["signers"] == 2 and n["198.51.100.1"]["signers"] == 1
    assert (n["m365:t-1"]["signs"], n["m365:t-1"]["signers"]) == (78, 15)
    assert eng.host("198.51.100.1", 60, now=T)["kpis"]["ports"] == 0             # not web traffic

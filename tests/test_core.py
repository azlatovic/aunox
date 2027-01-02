import gzip
import time
import json
import struct
import zlib

import pytest

from app.config import Settings
from app.engine import Engine
from app.gelf import ChunkBuffer, decode_payload
from app.parse import Flow, event_from_message, flow_from_netflow
from app.store import INTERNET_OTHER, Store


@pytest.fixture()
def env(tmp_path):
    cfg = tmp_path / "aunox.yaml"
    cfg.write_text("networks:\n  - {cidr: 10.20.1.0/24, name: servers}\n  - {cidr: 10.20.2.0/24, name: office}\n")
    s = Settings(cfg)
    st = Store(tmp_path / "aunox.db", s["archives"], s.is_internal)
    eng = Engine(s, st)
    eng.installed = 0          # tests use fixed old timestamps; skip the learning period
    return s, st, eng


def test_gelf_plain_gzip_zlib_and_chunks():
    msg = {"version": "1.1", "host": "x", "short_message": "hi", "_nf_src_address": "10.20.2.5"}
    raw = json.dumps(msg).encode()
    assert decode_payload(raw)["_nf_src_address"] == "10.20.2.5"
    assert decode_payload(gzip.compress(raw))["host"] == "x"
    assert decode_payload(zlib.compress(raw))["short_message"] == "hi"
    assert decode_payload(b"\x00garbage") is None
    data = gzip.compress(raw)
    parts = [data[i:i + 20] for i in range(0, len(data), 20)]
    cb = ChunkBuffer()
    out = None
    for i, p in reversed(list(enumerate(parts))):   # out of order on purpose
        out = cb.add("1.2.3.4", b"\x1e\x0f" + b"ABCDEFGH" + struct.pack("BB", i, len(parts)) + p) or out
    assert decode_payload(out)["_nf_src_address"] == "10.20.2.5"


def test_flow_direction_and_filters(env):
    s, _, _ = env
    m = {"_nf_src_address": "10.20.1.10", "_nf_dst_address": "10.20.2.5", "_nf_src_port": 443, "_nf_dst_port": 51234,
         "_nf_proto_name": "tcp", "_nf_bytes": 900}
    f = flow_from_netflow(m, s.is_internal, set(), set())
    assert (f.src, f.dst, f.port, f.proto) == ("10.20.2.5", "10.20.1.10", 443, "TCP")
    m2 = dict(m, _nf_src_address="8.8.8.8", _nf_dst_address="1.1.1.1")
    assert flow_from_netflow(m2, s.is_internal, set(), set()) is None       # no internal end
    m3 = dict(m, _nf_src_port=51234, _nf_dst_port=53)
    assert flow_from_netflow(m3, s.is_internal, {53}, set()) is None         # noise port


def test_events():
    e = event_from_message({"_graph_kind": "linux", "_graph_src": "::ffff:10.20.2.37", "_graph_ok": "false",
                            "_graph_user": "root", "_graph_method": "ssh", "_graph_target": "10.20.1.4", "host": "web-01"})
    assert (e.kind, e.src, e.target, e.ok, e.user) == ("login", "10.20.2.37", "10.20.1.4", False, "root")
    d = event_from_message({"_graph_kind": "dhcp", "_graph_ip": "10.20.2.44", "_graph_mac": "AA:BB:CC:00:11:22", "_graph_hostname": "laptop-7"})
    assert (d.kind, d.src, d.mac, d.name) == ("dhcp", "10.20.2.44", "aa:bb:cc:00:11:22", "laptop-7")


def test_dhcp_host_appears_before_flows(env):
    s, st, eng = env
    d = event_from_message({"_graph_kind": "dhcp", "_graph_ip": "10.20.2.44", "_graph_mac": "aa:bb:cc:00:11:22", "_graph_hostname": "laptop-7"})
    eng.add_event(d, 1_000_000)
    g = eng.graph(30, now=1_000_010)
    n = [x for x in g["nodes"] if x["ip"] == "10.20.2.44"][0]
    assert n["name"] == "laptop-7" and n["new"] and n["via"] == "DHCP lease"


def test_failed_logins_and_spraying(env):
    s, st, eng = env
    t = 2_000_000
    for i, user in enumerate(["root", "admin", "backup"]):
        eng.add_event(event_from_message({"_graph_kind": "linux", "_graph_src": "10.20.2.37", "_graph_ok": False,
                                          "_graph_user": user, "_graph_target": "10.20.1.4"}), t + i)
    eng.run_rules(t + 5)
    rules = {a["rule"] for a in eng.alarms_view(t - 60)}
    assert rules == {"failed_logins", "password_spraying"}
    a = eng.alarms[("failed_logins", "10.20.2.37")]
    assert a["count"] == 3 and a["targets"] == {"10.20.1.4": 3}
    eng.run_rules(t + 10)                       # no new evidence: count stays
    assert eng.alarms[("failed_logins", "10.20.2.37")]["count"] == 3
    eng.run_rules(t + 11 * 60)                  # quiet for 10 min: closes
    assert not eng.alarms and eng.recent_alarms


def test_scans(env):
    s, st, eng = env
    t = 3_000_000
    for p in range(20, 40):                     # 20 ports on one host
        eng.add_flow(Flow("10.20.2.37", "10.20.1.4", p, "TCP", 60, 1, 1), t)
    for h in range(1, 13):                      # 12 hosts on one port
        eng.add_flow(Flow("185.220.101.7", f"10.20.1.{h}", 22, "TCP", 60, 1, 1), t)
    for _ in range(30):                         # big flows are not probes
        eng.add_flow(Flow("10.20.2.5", "10.20.1.4", 443, "TCP", 90000, 1, 0), t)
    eng.run_rules(t + 5)
    keys = set(eng.alarms)
    assert ("vertical_scan", "10.20.2.37") in keys
    assert ("horizontal_scan", "185.220.101.7") in keys
    assert not any(k[1] == "10.20.2.5" for k in keys)


def test_archives_rollup_and_restart(env, tmp_path):
    s, st, eng = env
    base = 3_600_000                           # divisible by 900
    for m in range(15):                         # 15 minutes of traffic
        now = base + m * 60
        eng.live_ts = now
        eng.add_flow(Flow("10.20.2.5", "10.20.1.4", 443, "TCP", 1_000_000, 10), now + 1)
        eng.add_flow(Flow("10.20.2.5", "93.184.216.34", 443, "TCP", 500, 1), now + 1)   # small Internet peer
        eng.roll(now + 60)
    assert len(st.rows_a(0)) == 30
    b = st.rows_b(0)
    assert len(b) == 3 * 2                      # three 5-min slots, two pairs
    assert any(r[2] == INTERNET_OTHER for r in b)   # small Internet peer folded
    c = st.rows_c(0)
    assert {r[1] for r in c} == {"10.20.2.5", "10.20.1.4"}
    peak = max(r[5] for r in c)
    assert abs(peak - 1_000_500 * 8 / 60) < 1   # peak per minute kept (host total)
    # views over each archive
    now = base + 15 * 60
    for w in (30, 60, 480, 1440):
        g = eng.graph(w, now=now)
        assert any(e["a"] == "10.20.1.4" and e["b"] == "10.20.2.5" for e in g["edges"]), w
        h = eng.host("10.20.2.5", w, now=now)
        assert h["kpis"]["conns"] > 0, w
    # restart: a new engine on the same file sees the data
    eng.persist(now)
    eng2 = Engine(s, Store(tmp_path / "aunox.db", s["archives"], s.is_internal))
    assert "10.20.2.5" in eng2.hosts
    assert eng2.graph(60, now=now)["edges"]


def test_packs_build():
    from app import packs
    f = packs.flows_pack("10.0.0.9", 12202)
    e = packs.events_pack("10.0.0.9", 12201)
    for p in (f, e):
        assert p["parameters"][0]["default_value"] == "10.0.0.9"
        ids = {x["id"] for x in p["entities"]}
        for x in p["entities"]:
            if x["type"]["name"] == "stream":
                for o in x["data"]["outputs"]:
                    assert o["@value"] in ids
    pipe = [x for x in e["entities"] if x["type"]["name"] == "pipeline"][0]
    src = pipe["data"]["source"]["@value"]
    assert "stage 0" in src and "stage 3" in src and 'rule "aunox: mikrotik dhcp lease"' in src
    titles = [x["data"]["title"]["@value"] for x in e["entities"] if x["type"]["name"] == "pipeline_rule"]
    assert len(titles) == len(set(titles)) == 16


def test_new_hosts_not_marked_during_learning_period(env):
    s, st, eng = env
    eng.installed = 5_000_000
    d = event_from_message({"_graph_kind": "dhcp", "_graph_ip": "10.20.2.45", "_graph_mac": "aa:bb:cc:00:11:23"})
    eng.add_event(d, 5_000_100)                       # 100 s after install: part of the first inventory
    assert not any(n["ip"] == "10.20.2.45" for n in eng.graph(30, now=5_000_110)["nodes"])
    eng.add_event(event_from_message({"_graph_kind": "dhcp", "_graph_ip": "10.20.2.46"}), 5_003_000)
    n = [x for x in eng.graph(30, now=5_003_010)["nodes"] if x["ip"] == "10.20.2.46"][0]
    assert n["new"]


def test_host_series_before_first_rollup(env):
    s, st, eng = env
    base = 7_200_000
    eng.live_ts = base
    eng.add_flow(Flow("10.20.2.5", "10.20.1.4", 443, "TCP", 600_000, 5), base + 5)
    eng.roll(base + 60)
    eng.add_flow(Flow("10.20.2.5", "10.20.1.4", 443, "TCP", 300_000, 5), base + 70)
    for w in (60, 480, 1440):
        h = eng.host("10.20.2.5", w, now=base + 90)
        pts = [x for x in h["series"] if x["conns"]]
        assert pts and sum(x["conns"] for x in pts) == 10, w
        assert h["kpis"]["bps_peak"] >= 600_000 * 8 / 60 - 1, w


def test_probe_by_tcp_flags():
    from app.parse import is_probe
    assert is_probe("TCP", 2, 60, 300) == 1          # SYN only
    assert is_probe("TCP", 0x12, 60, 300) == 0       # SYN+ACK seen
    assert is_probe("TCP", 0x1b, 5000, 300) == 0     # normal connection
    assert is_probe("TCP", 0x14, 40, 300) == 0       # RST+ACK: refused but answered, counted by size elsewhere
    assert is_probe("TCP", None, 40, 300) == 1       # no flags: by size
    assert is_probe("UDP", None, 40, 300) == 1
    assert is_probe("UDP", None, 4000, 300) == 0


def test_nat_gateway_and_outbound_browsing_are_not_scans(env):
    s, st, eng = env
    t = 9_000_000
    for h in range(40):                                # NAT gateway: many Internet hosts on 443
        eng.add_flow(Flow("192.168.100.2", f"52.1.{h}.9", 443, "TCP", 60, 1, 1), t)
    for h in range(15):                                # an office PC opening many HTTPS connections
        eng.add_flow(Flow("10.20.2.5", f"104.16.{h}.1", 443, "TCP", 60, 1, 1), t)
    eng.run_rules(t + 5)
    assert not eng.alarms
    s.data["detection"]["outbound_internet_scans"] = True
    s.data["roles"] = {"192.168.100.2": "router"}
    eng.run_rules(t + 6)
    assert set(eng.alarms) == {("horizontal_scan", "10.20.2.5")}   # router still exempt
    s.data["roles"]["10.20.2.5"] = "scanner"
    eng.alarms.clear()
    eng.run_rules(t + 7)
    assert not eng.alarms


def test_internet_views_and_target_cap(env):
    s, st, eng = env
    t = 9_500_000
    s.data["detection"]["outbound_internet_scans"] = True
    for h in range(300):
        eng.add_flow(Flow("10.20.2.9", f"52.{h % 7}.{h}.1", 443, "TCP", 60, 1, 1), t)
    eng.run_rules(t + 5)
    a = eng.alarms[("horizontal_scan", "10.20.2.9")]
    assert len(a["targets"]) == 200 and a["detail"]["other_targets"] == 100
    top = eng.graph(30, now=t + 6, inet="top")
    ext = [n for n in top["nodes"] if n["g"] == "net"]
    assert len(ext) <= 30 + 10 + 1
    net16 = eng.graph(30, now=t + 6, inet="net16")
    # bare attempts are not drawn: only the alarm's shown targets appear, one by one
    assert len([n for n in net16["nodes"] if n["ip"].startswith("net16:")]) == 0
    assert len([n for n in net16["nodes"] if n["g"] == "net"]) == 10
    for h in range(200):                               # many /16 networks: only the busiest stay
        eng.add_flow(Flow("10.20.2.8", f"{20 + h % 100}.{h}.1.1", 443, "TCP", 5000, 1, 0), t)
    many = eng.graph(30, now=t + 6, inet="net16")
    assert len([n for n in many["nodes"] if n["ip"].startswith("net16:")]) <= 30
    hidden = eng.graph(30, now=t + 6, inet="hidden")
    assert len([n for n in hidden["nodes"] if n["g"] == "net"]) == 10     # only the shown alarm targets
    src = [n for n in top["nodes"] if n["ip"] == "10.20.2.9"][0]
    assert src["att_out"] == 300


def test_monitoring_edges_flagged(env):
    s, st, eng = env
    s.data["roles"] = {"10.20.1.30": "monitoring"}
    eng.add_flow(Flow("10.20.1.30", "10.20.1.4", 10050, "TCP", 900, 3, 0), 9_600_000)
    g = eng.graph(30, now=9_600_010)
    assert g["edges"][0]["mon"] is True
    assert [n["role"] for n in g["nodes"] if n["ip"] == "10.20.1.30"] == ["monitoring"]


def test_dismiss_old_and_by_role(env):
    s, st, eng = env
    t = 9_700_000
    s.data["detection"]["outbound_internet_scans"] = True      # behave like 0.2.0
    for h in range(15):
        eng.add_flow(Flow("192.168.100.2", f"52.9.{h}.1", 443, "TCP", 60, 1, 1), t)
        eng.add_flow(Flow("10.20.2.5", f"104.9.{h}.1", 443, "TCP", 60, 1, 1), t)
    for p in range(20):
        eng.add_flow(Flow("10.20.2.37", "10.20.1.4", p, "TCP", 60, 1, 1), t)
    eng.run_rules(t + 5)
    assert len(eng.alarms) == 3
    s.data["detection"]["outbound_internet_scans"] = False    # 0.2.1 default: old outbound alarms are obsolete
    assert eng.dismiss_obsolete(t + 6) == 2
    assert set(eng.alarms) == {("vertical_scan", "10.20.2.37")}
    g = eng.graph(30, now=t + 7)
    assert {a["src"] for a in g["alarms"]} == {"10.20.2.37"}
    assert not [n for n in g["nodes"] if n["ip"].startswith("52.9.")][:1] or all(n["att_in"] == 0 for n in g["nodes"] if n["ip"].startswith("52.9."))
    assert eng.dismiss_source("10.20.2.37", t + 8) == 1
    assert not eng.alarms and not eng.graph(30, now=t + 9)["alarms"]
    h = eng.host("10.20.2.37", 60, now=t + 9)
    assert h["problems"] and h["problems"][0]["detail"]["dismissed"]
    eng2 = Engine(s, st)                                      # restart: dismissed alarms stay dismissed
    assert not eng2.alarms


def test_group_cache_follows_network_changes(tmp_path):
    cfg = tmp_path / "aunox.yaml"
    cfg.write_text("networks: []\n")
    s = Settings(cfg)
    assert s.group_of("10.9.9.9")[0] == "10.9.9.0/24"
    s.data["networks"] = [{"cidr": "10.9.0.0/16", "name": "lab"}]
    s.save()
    assert s.group_of("10.9.9.9")[0] == "10.9.0.0/16"


def test_baseline_learns_then_flags_new(env):
    _, _, eng = env
    bl = eng.baseline
    t0 = bl.since
    # learning period: everything is normal, no events
    eng.add_flow(Flow("10.20.2.5", "10.20.1.4", 445, "TCP", 9000, 3, 0), t0 + 30)
    eng.add_flow(Flow("10.20.2.5", "142.250.1.1", 443, "TCP", 9000, 3, 0), t0 + 30)
    eng.roll(t0 + 61)
    assert len(bl.rows) == 2 and not bl.is_new(("10.20.2.5", "10.20.1.4", 445), t0)
    after = bl.learn_end() + 120
    eng.live_ts = after - after % 60
    eng.add_flow(Flow("10.20.2.5", "10.20.1.4", 3389, "TCP", 9000, 2, 0), after)       # new: RDP
    eng.add_flow(Flow("10.20.2.5", "8.8.8.8", 443, "TCP", 900, 1, 0), after)          # HTTPS to Internet: known
    eng.add_flow(Flow("10.20.2.9", "10.20.1.4", 22, "TCP", 60, 1, 1), after)          # only an attempt: not behaviour
    eng.roll(after + 61)
    k = ("10.20.2.5", "10.20.1.4", 3389)
    assert bl.is_new(k, after) and not bl.is_new(("10.20.2.5", "internet", 443), after)
    assert ("10.20.2.9", "10.20.1.4", 22) not in bl.rows
    ev = [e for e in eng.store.events_for("10.20.2.5", 0) if e["kind"] == "new_behaviour"]
    assert len(ev) == 1 and ":3389" in ev[0]["text"]
    g = eng.graph(60, now=after + 70)
    e = [x for x in g["edges"] if {x["a"], x["b"]} == {"10.20.2.5", "10.20.1.4"}][0]
    assert e["unusual"] == [3389] and g["baseline"]["new"] == 1
    # seen again on another day: normal by itself; or confirmed by hand
    assert eng.baseline.confirm_host("10.20.2.5", after) >= 1 and not bl.is_new(k, after)
    bl.flush(after)
    from app.baseline import Baseline
    again = Baseline(eng.store.db, eng.s, eng.store.meta_get, eng.store.meta_set)
    assert again.rows[k][5] == 1 and again.since == bl.since


def test_admin_access_marks_and_the_way_back(env):
    _, _, eng = env
    bl, day = eng.baseline, 86400
    t = bl.learn_end() + 10 * day
    minute = lambda port, src="10.20.2.5", dst="10.20.1.4": {(src, dst, port, "TCP"): [2, 900]}
    rdp, web, out = ("10.20.2.5", "10.20.1.4", 3389), ("10.20.2.5", "10.20.1.4", 8443), ("10.20.2.5", "internet", 22)
    for i in range(3):                                                    # three days in a row
        for m in (minute(3389), minute(8443), minute(22, dst="142.250.1.1")):
            bl.learn(t + i * day, m, {})
    now = t + 2 * day
    assert bl.is_new(rdp, now) and not bl.is_new(web, now) and not bl.is_new(out, now)       # only administration stays unusual
    eng.new_behaviour(now, [rdp, web])
    assert [e["text"].split(":")[0] for e in eng.store.events_for("10.20.2.5", now)] in (["Admin access", "New behaviour"], ["New behaviour", "Admin access"])
    assert bl.mark(rdp, True) and not bl.is_new(rdp, now) and not bl.mark(("a", "b", 1), True)
    assert bl.mark(web, False) and bl.is_new(web, now)
    assert bl.learn(now + day, minute(8443), {}) == [web] and bl.learn(now + day + 60, minute(8443), {}) == []       # said once a day
    rows = eng.learned("10.20.1.4", now=now + day)["rows"]
    assert [(r["port"], r["marked"], r["new"]) for r in rows] == [(8443, 2, True), (3389, 1, False)]
    assert [r["port"] for r in eng.learned("10.20.1.4", "3389", now)["rows"]] == [3389]
    bl.prune(now + 200 * day)
    assert rdp in bl.rows and web in bl.rows and out not in bl.rows       # marked by hand: kept for a year
    bl.prune(now + 370 * day)
    assert not bl.rows


def test_routing_from_exporter(env):
    _, _, eng = env
    t = 1_700_000_000
    eng.add_flow(Flow("10.20.2.5", "10.20.1.4", 445, "TCP", 9000, 3, 0, "10.20.1.1"), t)
    eng.add_flow(Flow("10.20.2.5", "8.8.8.8", 443, "TCP", 500, 1, 0, "10.20.1.1"), t)
    eng.add_flow(Flow("10.20.2.5", "10.20.2.6", 80, "TCP", 500, 1, 0, "10.20.1.1"), t)   # same group: no path
    g = eng.graph(60, now=t + 30)
    r = g["routing"]
    assert [x["id"] for x in r["routers"]] == ["10.20.1.1"]
    assert r["gateways"]["10.20.1.0/24"]["ip"] == "10.20.1.1" and r["gateways"]["net"]["name"] == "NAT"
    pairs = {(p["a"], p["b"]): p["via"] for p in r["paths"]}
    assert pairs[("10.20.1.0/24", "10.20.2.0/24")] == ["10.20.1.1"] and ("10.20.2.0/24", "net") in pairs
    eng.save_routing(t + 40)
    from app.engine import Engine
    assert "10.20.1.1" in Engine(eng.s, eng.store).exporters


def test_exporter_from_gelf():
    from app.parse import exporter, flow_from_batch_item
    assert exporter({"host": "192.0.2.1", "_nf_src_address": "x"}) == "192.0.2.1"
    assert flow_from_batch_item({"src": "10.0.0.1", "dst": "10.0.0.2", "port": 80, "exp": "192.0.2.1"}).exp == "192.0.2.1"


def test_hidden_network_not_drawn(env):
    s, _, eng = env
    s.data["networks"][1]["hidden"] = True       # office
    t = 1_700_000_000
    eng.add_flow(Flow("10.20.2.5", "10.20.1.4", 445, "TCP", 9000, 3, 0), t)
    eng.add_flow(Flow("10.20.1.9", "10.20.1.4", 22, "TCP", 900, 1, 0), t)
    g = eng.graph(60, now=t + 30)
    assert {n["ip"] for n in g["nodes"]} == {"10.20.1.9", "10.20.1.4"}
    assert all(gr["id"] != "10.20.2.0/24" for gr in g["groups"])


def test_router_merge_and_primary(env):
    s, _, eng = env
    t = 1_700_000_000
    eng.add_flow(Flow("10.20.2.5", "10.20.1.4", 445, "TCP", 9000, 3, 0, "10.20.1.1"), t)
    eng.add_flow(Flow("10.20.2.5", "8.8.8.8", 443, "TCP", 500, 1, 0, "10.20.2.1"), t)
    s.data["roles"] = {"10.20.1.4": "monitoring"}
    g = eng.graph(60, now=t + 30)
    assert len(g["routing"]["routers"]) == 2 and g["primary"] == "10.20.1.0/24"
    s.data["routers"] = {"10.20.2.1": {"same_as": "10.20.1.1"}}
    g = eng.graph(60, now=t + 30)
    r = g["routing"]["routers"]
    assert len(r) == 1 and r[0]["addresses"] == ["10.20.1.1", "10.20.2.1"]
    assert all(p["via"] == ["10.20.1.1"] for p in g["routing"]["paths"])
    s.data["ui"]["primary"] = "10.20.2.0/24"
    assert eng.graph(60, now=t + 30)["primary"] == "10.20.2.0/24"


def test_unanswered_attempts_make_no_hosts(env):
    s, _, eng = env
    t = 1_700_000_000
    for h in range(2, 200):                              # a discovery sweep nobody answers
        eng.add_flow(Flow("10.20.1.30", f"10.20.2.{h}", 80, "TCP", 60, 1, 1), t)
    eng.add_flow(Flow("10.20.1.30", "10.20.2.7", 443, "TCP", 9000, 3, 0), t)   # one real answer
    g = eng.graph(30, now=t + 10)
    assert {n["ip"] for n in g["nodes"]} == {"10.20.1.30", "10.20.2.7"}
    assert "10.20.2.150" not in eng.hosts
    assert len(eng.probes) == 198                        # still seen by the scan rules


def test_hypervisor_not_a_router_and_counted_once(env):
    s, _, eng = env
    t = 1_700_000_000
    eng.live_ts = t - t % 60
    # a VM on hypervisor 10.20.1.5 talks to the office; both the hypervisor and the router report it
    for exp in ("10.20.1.5", "10.20.1.1"):
        eng.add_flow(Flow("10.20.1.40", "10.20.2.9", 445, "TCP", 9000, 3, 0, exp), t)
    for _ in range(50):  # VM to VM on the same host: only the hypervisor sees it
        eng.add_flow(Flow("10.20.1.40", "10.20.1.41", 5432, "TCP", 1000, 1, 0, "10.20.1.5"), t)
    assert eng.live[("10.20.1.40", "10.20.2.9", 445, "TCP")] == [3, 9000]          # once, not twice
    r = eng.graph(60, now=t + 30)["routing"]
    assert {x["id"] for x in r["routers"]} == {"10.20.1.5", "10.20.1.1"}
    assert [x for x in r["routers"] if x["id"] == "10.20.1.5"][0]["suggest_hv"] is True
    s.data["routers"] = {"10.20.1.5": {"kind": "hypervisor"}}
    g = eng.graph(60, now=t + 30)
    assert [x["id"] for x in g["routing"]["routers"]] == ["10.20.1.1"]
    assert all(p["via"] == ["10.20.1.1"] for p in g["routing"]["paths"])
    vm = [n for n in g["nodes"] if n["ip"] == "10.20.1.40"][0]
    assert vm["runs_on"] == "10.20.1.5"


def test_vm_cover_does_not_take_clients(env):
    s, _, eng = env
    t = 1_700_000_000
    s.data["routers"] = {"10.20.1.13": {"kind": "hypervisor"}}
    # VMs .40 and .41 on the hypervisor; clients .5-.9 in the same network use them (only the hypervisor sees that)
    for c in range(5, 10):
        for vm in (40, 41):
            eng.add_flow(Flow(f"10.20.1.{c}", f"10.20.1.{vm}", 443, "TCP", 5000, 2, 0, "10.20.1.13"), t)
    eng.add_flow(Flow("10.20.1.42", "1.1.1.1", 443, "TCP", 900, 1, 0, "10.20.1.13"), t)    # talks to the Internet: a VM
    eng.add_flow(Flow("10.20.1.42", "10.20.1.6", 22, "TCP", 900, 1, 0, "10.20.1.13"), t)
    v = eng.vms()
    assert set(v) == {"10.20.1.40", "10.20.1.41", "10.20.1.42"} and set(v.values()) == {"10.20.1.13"}


def test_dhcp_placeholder_names_dropped():
    from app.parse import useful_name
    assert useful_name("wlan0") == "" and useful_name("localhost") == "" and useful_name("MAS4004B2762") == "MAS4004B2762"


def test_any_host_can_be_hypervisor_and_vms_by_hand(env):
    s, _, eng = env
    t = 1_700_000_000
    eng.add_flow(Flow("10.20.1.40", "10.20.2.9", 445, "TCP", 9000, 3, 0, "10.20.1.1"), t)
    eng.add_flow(Flow("10.20.1.13", "10.20.1.30", 8006, "TCP", 900, 1, 0, ""), t)
    s.data["routers"] = {"10.20.1.13": {"kind": "hypervisor"}}           # sends no NetFlow
    s.data["vms"] = {"10.20.1.40": "10.20.1.13"}
    g = eng.graph(60, now=t + 30)
    assert [h["id"] for h in g["hypervisors"]] == ["10.20.1.13"] and g["hypervisors"][0]["vms"] == 1
    assert [n for n in g["nodes"] if n["ip"] == "10.20.1.40"][0]["runs_on"] == "10.20.1.13"
    s.data["vms"] = {"10.20.1.40": ""}                                     # not a VM, by hand
    assert eng.runs_on("10.20.1.40") == ""


def test_ordinary_host_sending_netflow_is_not_a_router(env):
    s, _, eng = env
    t = 1_700_000_000
    for i in range(10):
        # .20 reports only its own traffic; .1 forwards other hosts' traffic
        eng.add_flow(Flow("10.20.1.20", f"10.20.2.{i + 5}", 443, "TCP", 9000, 30, 0, "10.20.1.20"), t)
        eng.add_flow(Flow("10.20.1.30", f"10.20.2.{i + 5}", 443, "TCP", 9000, 30, 0, "10.20.1.1"), t)
    eng.add_flow(Flow("10.20.1.31", "10.20.1.32", 8080, "TCP", 900, 20, 0, "10.20.1.20"), t)   # strays softflowd saw
    ids = lambda: {x["id"] for x in eng.graph(60, now=t + 30)["routing"]["routers"]}
    assert ids() == {"10.20.1.1"} and eng.device_kind("10.20.1.20") == ("host", False)
    s.data["routers"] = {"10.20.1.20": {"kind": "router"}, "10.20.1.1": {"kind": "host"}}     # by hand wins
    assert ids() == {"10.20.1.20"}
    r = eng.graph(60, now=t + 30)["routing"]
    assert all(p["via"] == ["10.20.1.20"] for p in r["paths"])


def test_peers_marked_only_during_a_live_attack_on_this_host(env):
    _, _, eng = env
    t = 1_700_000_000
    for h in range(4, 20):      # .9 scans the servers; two of its targets also talk to each other
        eng.add_flow(Flow("10.20.2.9", f"10.20.1.{h}", 22, "TCP", 9000, 2, 1), t)
    eng.add_flow(Flow("10.20.1.4", "10.20.1.5", 443, "TCP", 9000, 3, 0), t)
    eng.tick(t + 1)
    marks = lambda ip, now: {p["ip"]: p["bad"] for p in eng.host(ip, 60, now=now)["peers"]}
    assert marks("10.20.1.4", t + 5) == {"10.20.2.9": "attacker", "10.20.1.5": ""}     # not the fellow target
    for h in range(20, 90):     # many busier peers do not push the attacker off the list
        eng.add_flow(Flow(f"10.20.1.{h}", "10.20.1.4", 443, "TCP", 900000, 3, 0), t)
    first = eng.host("10.20.1.4", 60, now=t + 5)["peers"][0]
    assert first["ip"] == "10.20.2.9" and first["bad"] == "attacker"
    assert marks("10.20.2.9", t + 5)["10.20.1.4"] == "attacked"
    eng.dismiss_source("10.20.2.9", t + 6)
    assert set(marks("10.20.1.4", t + 7).values()) == {""}


def test_alarm_levels(env):
    from app.parse import Event
    s, _, eng = env
    t = 1_700_000_000
    lv = lambda now: {(a["rule"], a["src"]): (a["level"], a["active"], a["live"]) for a in eng.alarms_view(0, now=now)}
    login = lambda src, ok, now, user="root": eng.add_event(Event(kind="login", src=src, target="10.20.1.4", user=user, method="ssh", ok=ok), now)
    for h in range(4, 20):
        eng.add_flow(Flow("10.20.2.9", f"10.20.1.{h}", 22, "TCP", 60, 1, 1), t)
    eng.run_rules(t)
    assert lv(t)[("horizontal_scan", "10.20.2.9")] == (1, True, True)
    for i in range(3):
        login("10.20.2.8", False, t + i)
    eng.run_rules(t + 5)
    login("10.20.2.8", True, t + 6)                                   # mistyped three times, then in: not serious
    assert lv(t + 6)[("failed_logins", "10.20.2.8")][0] == 2
    for i in range(3):
        login("185.220.101.7", False, t + i)
    eng.run_rules(t + 7)
    login("185.220.101.7", True, t + 8)                               # from the Internet: serious
    for i in range(3):
        login("10.20.2.9", False, t + i)                              # the scanner now tries passwords
    eng.run_rules(t + 9)
    now = lv(t + 9)
    assert now[("failed_logins", "185.220.101.7")][0] == 4 and now[("failed_logins", "10.20.2.9")][0] == 4
    eng.run_rules(t + 4000)                                           # quiet: levels 3+ stay open until dismissed
    now = lv(t + 4000)
    assert now[("horizontal_scan", "10.20.2.9")][1] is False
    assert now[("failed_logins", "185.220.101.7")] == (4, True, False)
    g = eng.graph(600, now=t + 4000)
    assert [n["lvl_out"] for n in g["nodes"] if n["ip"] == "10.20.2.9"] == [4]
    eng.dismiss_source("185.220.101.7", t + 4001)
    assert ("failed_logins", "185.220.101.7") not in lv(t + 4001)


def test_scan_targets_that_do_not_exist_are_not_drawn(env):
    s, _, eng = env
    t = 1_700_000_000
    eng.add_flow(Flow("10.20.2.9", "10.20.1.7", 22, "TCP", 9000, 3, 0), t)          # answers
    eng.touch_host("10.20.1.8", t, "DHCP lease")                                    # known, silent
    eng.touch_host("10.20.1.90", t, "alarm")                                        # left behind by an older version
    for h in range(2, 200):
        eng.add_flow(Flow("10.20.2.9", f"10.20.1.{h}", 22, "TCP", 60, 1, 1), t)
    eng.run_rules(t + 1)
    g = eng.graph(600, now=t + 10)
    assert {n["ip"] for n in g["nodes"]} == {"10.20.2.9", "10.20.1.7", "10.20.1.8"}
    a = next(n for n in g["nodes"] if n["ip"] == "10.20.2.9")
    assert (a["lvl_out"], a["att_t"], a["att_none"]) == (1, 198, 196)
    assert "10.20.1.150" not in eng.hosts
    eng.add_flow(Flow("10.20.1.90", "10.20.2.9", 443, "TCP", 9000, 3, 0), t + 20)   # it shows up later
    assert eng.exists("10.20.1.90")


def test_machine_with_two_network_cards_is_not_a_router(env):
    s, _, eng = env
    t = 1_700_000_000
    exp = "10.20.1.22"                                    # winflowd sends under this address ...
    for i in range(9):                                    # ... but reports mostly its card in the other network
        eng.add_flow(Flow("10.20.2.22", f"10.20.2.{i + 60}", 389, "TCP", 9000, 30, 0, exp), t)
    eng.add_flow(Flow("10.20.2.22", "192.168.5.7", 443, "TCP", 9000, 20, 0, exp), t)
    eng.add_flow(Flow("10.20.1.22", "10.20.1.5", 443, "TCP", 9000, 20, 0, exp), t)
    # a router of a small site: every client talks to the router itself and through it, never seen among each other
    for c in range(5):
        eng.add_flow(Flow(f"10.20.2.{c + 100}", "10.20.2.1", 53, "UDP", 9000, 10, 0, "10.20.2.1"), t)
        eng.add_flow(Flow(f"10.20.2.{c + 100}", "192.168.5.8", 443, "TCP", 9000, 60, 0, "10.20.2.1"), t)
    assert eng.device_kind(exp) == ("host", False) and eng.own_addresses(exp) == ["10.20.1.22", "10.20.2.22"]
    assert eng.device_kind("10.20.2.1") == ("router", False)
    r = eng.graph(60, now=t + 30)["routing"]
    assert [x["id"] for x in r["routers"]] == ["10.20.2.1"]
    eng.exp_pairs.clear()                                 # after a restart the answer is remembered
    eng.live_ts += 60
    assert eng.device_kind(exp)[0] == "host"


def test_routers_belong_to_a_site(env):
    s, _, eng = env
    s.data["networks"] = [{"cidr": "10.20.1.0/24", "name": "Main - LAN"}, {"cidr": "10.20.9.0/24", "name": "Main - tunnel"},
                          {"cidr": "10.20.2.0/24", "name": "Branch - LAN"}, {"cidr": "10.20.3.0/24", "name": "Other - LAN"}]
    s.reload_groups() if hasattr(s, "reload_groups") else s._groups.clear()
    t = 1_700_000_000
    # the branch router reports with its tunnel address, which lies in a network of the main site
    for exp in ("10.20.1.1", "10.20.9.43"):
        eng.add_flow(Flow("10.20.2.5", "10.20.1.4", 445, "TCP", 9000, 3, 0, exp), t)
    eng.add_flow(Flow("10.20.2.5", "8.8.8.8", 443, "TCP", 900, 3, 0, "10.20.9.43"), t)
    eng.add_flow(Flow("10.20.1.7", "8.8.8.8", 443, "TCP", 9000, 3, 0, "10.20.1.1"), t)
    eng.add_flow(Flow("10.20.3.7", "10.20.1.4", 443, "TCP", 9000, 3, 0, "10.20.1.1"), t)
    site = lambda: {r["id"]: r["site"] for r in eng.graph(60, now=t + 30)["routing"]["routers"]}
    assert site() == {"10.20.1.1": "Main", "10.20.9.43": "Branch"}
    s.data["routers"] = {"10.20.9.43": {"site": ""}}
    assert site()["10.20.9.43"] == ""
    s.data["routers"] = {"10.20.9.43": {"site": "Other"}}
    assert site()["10.20.9.43"] == "Other"


def test_a_router_belongs_where_it_is_the_gateway(env):
    s, _, eng = env
    s.data["networks"] = [{"cidr": "10.20.1.0/24", "name": "Main - LAN"}, {"cidr": "10.20.9.0/24", "name": "Main - tunnel"},
                          {"cidr": "10.20.2.0/24", "name": "Branch - LAN"}, {"cidr": "10.20.3.0/24", "name": "Other - LAN"},
                          {"cidr": "10.20.4.0/24", "name": "Fourth - LAN"}]
    s.save()
    t = 1_700_000_000
    # nearly everything the routers of the branch and of the fourth site report is somebody else's traffic
    for exp in ("10.20.9.43", "10.20.9.44"):
        eng.add_flow(Flow("10.20.3.5", "10.20.1.4", 445, "TCP", 900000, 30, 0, exp), t)
    eng.add_flow(Flow("10.20.2.5", "10.20.1.4", 445, "TCP", 900, 1, 0, "10.20.9.43"), t)
    eng.add_flow(Flow("10.20.4.5", "10.20.1.4", 445, "TCP", 900, 1, 0, "10.20.9.44"), t)
    eng.add_flow(Flow("10.20.3.5", "10.20.1.4", 445, "TCP", 900000, 30, 0, "10.20.1.1"), t)
    site = lambda: {r["id"]: r["site"] for r in eng.graph(60, now=t + 30)["routing"]["routers"]}
    assert site()["10.20.9.43"] != "Branch"
    s.data["hosts"] = {"10.20.9.43": "branch-gw", "10.20.2.1": "Branch-GW", "10.20.9.44": "fourth-gw", "10.20.4.200": "fourth-gw"}
    assert site() == {"10.20.1.1": "Main", "10.20.9.43": "Branch", "10.20.9.44": "Fourth"}
    s.data["hosts"]["10.20.3.254"] = "branch-gw"                    # the gateway of two sites: traffic decides again
    assert site()["10.20.9.43"] != "Branch"


def test_broadcast_is_nobody_on_either_side(env):
    s, _, _ = env
    s.data["networks"] = [{"cidr": "192.168.100.0/23", "name": "Office"}, {"cidr": "10.9.0.0/25", "name": "Small"}]
    s.save()
    parse = lambda src, sport, dst, dport: flow_from_netflow(
        {"_nf_src_address": src, "_nf_dst_address": dst, "_nf_src_port": sport, "_nf_dst_port": dport, "_nf_proto_name": "UDP", "_nf_bytes": 60},
        s.is_internal, set(), set(), broadcasts=s.broadcasts)
    # a device looks for others on a high port: this used to be turned round into a scan from the broadcast address
    assert parse("192.168.101.20", 44409, "192.168.101.255", 56700) is None
    assert parse("192.168.101.20", 56700, "192.168.101.255", 6667) is None
    assert parse("10.9.0.5", 44409, "10.9.0.127", 56700) is None             # the last address of a /25
    assert parse("10.9.0.5", 44409, "10.9.0.126", 5000) is not None
    assert parse("192.168.101.20", 44409, "239.1.2.3", 56700) is None
    # both halves of a /23 are one group
    assert s.group_of("192.168.100.7")[0] == s.group_of("192.168.101.20")[0] == "192.168.100.0/23"


def test_a_quiet_machine_with_softflowd_is_never_taken_for_a_router(env):
    s, _, eng = env
    t = 1_700_000_000
    kind = lambda ip: eng.device_kind(ip)[0]
    exp = "10.20.1.51"
    eng.add_flow(Flow("10.20.1.60", "10.20.1.70", 445, "TCP", 900, 1, 0, exp), t)      # overheard before it says anything
    assert kind(exp) == "host"
    for i in range(12):                                   # one connection after another, from the first one on
        eng.add_flow(Flow(exp, f"10.20.2.{i + 5}", 443, "TCP", 900, 1, 0, exp), t + i)
        assert kind(exp) == "host"
    # its card also hears its neighbours talk to each other (switch flooding, promiscuous mode)
    for i in range(8):
        eng.add_flow(Flow("10.20.1.60", f"10.20.1.{i + 70}", 445, "TCP", 900, 1, 0, exp), t + 20)
    for i in range(40):
        eng.add_flow(Flow(exp, f"10.20.2.{i + 5}", 443, "TCP", 900, 1, 0, exp), t + 30)
    for i in range(15):
        eng.add_flow(Flow("10.20.1.60", f"10.20.1.{i + 70}", 445, "TCP", 900, 1, 0, exp), t + 40)
    assert kind(exp) == "host"
    # a real router shows it at once, although others also talk to the router itself
    gw = "10.20.1.1"
    for i in range(25):
        eng.add_flow(Flow(f"10.20.1.{i + 100}", "192.0.2.7", 443, "TCP", 900, 1, 0, gw), t + 50)
        if i % 3 == 0:
            eng.add_flow(Flow(f"10.20.1.{i + 100}", gw, 8291, "TCP", 900, 1, 0, gw), t + 50)
    assert kind(gw) == "router"
    # one that hears mostly others is no ordinary machine, even inside one network (a hypervisor, a mirror port)
    for i in range(60):
        eng.add_flow(Flow(f"10.20.1.{i + 100}", f"10.20.1.{200 + i % 9}", 445, "TCP", 900, 1, 0, "10.20.1.13"), t + 60)
    eng.add_flow(Flow("10.20.1.13", "10.20.1.200", 445, "TCP", 900, 9, 0, "10.20.1.13"), t + 60)
    assert kind("10.20.1.13") == "router"


def _nmap(ip, scanner="10.20.2.9", sport=40123):
    """What `nmap -sn` and a few port probes leave in NetFlow for an address where a firewall answers and nobody lives."""
    m = lambda a, b, sp, dp, proto, fl, by: {"nf_src_address": a, "nf_dst_address": b, "nf_src_port": sp, "nf_dst_port": dp, "nf_proto_name": proto, "nf_tcp_flags": fl, "nf_bytes": by}
    return [m(scanner, ip, 0, 2048, "ICMP", 0, 28), m(scanner, ip, 0, 2048, "ICMP", 0, 560), m(scanner, ip, sport, 443, "TCP", 2, 44), m(scanner, ip, sport, 80, "TCP", 16, 40),
            m(ip, scanner, 80, sport, "TCP", 4, 40), m(ip, scanner, 443, sport, "TCP", 20, 40), m(ip, scanner, 50001, sport, "TCP", 20, 40), m(scanner, ip, sport, 50001, "TCP", 2, 44),
            m(scanner, ip, sport, 161, "UDP", 0, 60), m(scanner, ip, sport, 53, "UDP", 0, 700)]


def _feed(s, eng, msgs, t):
    from app.parse import flow_from_netflow
    for m in msgs:
        f = flow_from_netflow(m, s.is_internal, set(), set(), 300)
        if f:
            eng.add_flow(f, t)


def test_nmap_sweep_draws_nobody_who_is_not_there(env):
    s, st, eng = env
    t = 1_700_000_000
    eng.baseline.since = t - 30 * 86400                      # learning is over: everything new is unusual
    _feed(s, eng, [{"nf_src_address": "10.20.2.9", "nf_dst_address": "10.20.1.7", "nf_src_port": 41000, "nf_dst_port": 22, "nf_proto_name": "TCP", "nf_tcp_flags": 27, "nf_bytes": 9000}], t)
    for h in range(0, 255):
        _feed(s, eng, _nmap(f"10.20.1.{h}"), t + 1)
    eng.run_rules(t + 2)
    eng.roll(t + 60)
    g = eng.graph(30, now=t + 61)
    assert {n["ip"] for n in g["nodes"]} == {"10.20.2.9", "10.20.1.7"}
    a = next(n for n in g["nodes"] if n["ip"] == "10.20.2.9")
    assert a["att_out"] > 0 and a["att_none"] > 190          # the alarm still knows the whole sweep
    assert not any(x["src"] != "10.20.2.9" for x in g.get("alarms", eng.alarms.values()))      # nobody scans back
    assert g["baseline"]["new"] <= 3 and not any(k[1] != "10.20.1.7" for k in eng.baseline.rows)


def test_keepalive_and_one_way_udp_between_known_hosts_still_count(env):
    s, st, eng = env
    t = 1_700_000_000
    m = {"nf_src_address": "10.20.2.9", "nf_dst_address": "10.20.1.7", "nf_src_port": 41000, "nf_dst_port": 5432, "nf_proto_name": "TCP", "nf_tcp_flags": 24, "nf_bytes": 9000}
    _feed(s, eng, [m], t)
    eng.roll(t + 60)
    _feed(s, eng, [{**m, "nf_tcp_flags": 16, "nf_bytes": 52}, {**m, "nf_dst_port": 514, "nf_proto_name": "UDP", "nf_tcp_flags": 0, "nf_bytes": 900}], t + 61)
    assert {k[2] for k in eng.live} == {5432, 514}
    _feed(s, eng, [{**m, "nf_dst_address": "10.20.1.8", "nf_dst_port": 514, "nf_proto_name": "UDP", "nf_tcp_flags": 0, "nf_bytes": 900000}], t + 62)
    assert eng.exists("10.20.1.8")                            # a real stream, though nothing comes back


def test_leftovers_of_older_scans_are_forgotten_once(env):
    s, st, eng = env
    now = int(time.time())
    bl = eng.baseline
    bl.since = now - 30 * 86400
    st.save_alarm({"rule": "horizontal_scan", "src": "10.20.2.9", "start": now - 3600, "last": now - 3000, "count": 255, "active": False,
                   "targets": {f"10.20.1.{h}": 1 for h in range(1, 200)}, "detail": {}})
    row = lambda first, conns=1: [first, first, 1, first // 86400, conns, 0]
    for h in range(1, 251):
        bl.rows[("10.20.2.9", f"10.20.1.{h}", 80)] = row(now - 3500)
        eng.touch_host(f"10.20.1.{h}", now - 3500, "NetFlow")
    bl.rows[("10.20.2.9", "10.20.1.7", 22)] = row(now - 3400, 40)                 # a real connection
    bl.rows[("10.20.2.20", "10.20.1.8", 22)] = row(now - 3400)                    # somebody else, at the same time
    bl.rows[("10.20.2.9", "10.20.1.9", 22)] = row(now - 9 * 3600)                 # before the scan
    eng.touch_host("10.20.1.10", now - 3500, "DHCP lease", mac="AA:BB:CC:00:11:22")
    st.meta_set("forgot_scanned", "")
    eng.forget_scanned(now)
    assert len(bl.rows) == 3 and {ip for ip in eng.hosts if ip.startswith("10.20.1.")} == {"10.20.1.7", "10.20.1.8", "10.20.1.9", "10.20.1.10"}
    bl.rows[("10.20.2.9", "10.20.1.99", 80)] = row(now - 3500)
    eng.forget_scanned(now)
    assert len(bl.rows) == 4                                  # only once


def test_a_scan_from_inside_reaches_graylog_and_carries_a_link(env):
    from app.outputs import Outputs
    s, st, eng = env
    s.data["outputs"]["graylog"].update(enabled=True, host="10.20.1.8", min_level=2, url="http://10.20.1.5:8090")
    s.data["outputs"]["webhook"].update(enabled=True, url="http://10.20.1.9/", min_level=2)
    o = Outputs(s, st)
    got = []
    o.put = lambda out, m: got.append((out, m))
    a = lambda src, rule: {"rule": rule, "src": src, "targets": {"10.20.1.7": 1}, "count": 20, "start": 1, "last": 2, "detail": {}}
    o.alarm(a("10.20.2.9", "horizontal_scan"), 1, "Horizontal scan", lambda ip: ip, 1000)
    o.alarm(a("203.0.113.9", "horizontal_scan"), 1, "Horizontal scan", lambda ip: ip, 1000)
    assert [(out, m["source_ip"], m["inside"], m["link"]) for out, m in got] == [("graylog", "10.20.2.9", True, "http://10.20.1.5:8090/host/10.20.2.9")]
    sent = []
    o._gelf = lambda cfg, g: sent.append(g)
    o._graylog({}, got[0][1])
    assert sent[0]["_aunox_inside"] == "yes" and sent[0]["_aunox_link"].endswith("/host/10.20.2.9") and sent[0]["_aunox_level"] == 1
    from app import packs                                     # every field the mail alerts use is one that is sent
    import re
    used = set(re.findall(r"source\.(\w+)", str(packs.mail_pack(["a@example.com"]))))
    assert {"_" + u for u in used} - set(sent[0]) <= {"_aunox_site"}


def test_a_server_that_is_down_does_not_scan_its_clients(env):
    s, st, eng = env
    t = int(time.time()) - 120
    m = lambda a, b, port: {"nf_src_address": a, "nf_dst_address": b, "nf_src_port": 0, "nf_dst_port": port, "nf_proto_name": "ICMP", "nf_tcp_flags": 0, "nf_bytes": 88}
    _feed(s, eng, [m("203.0.113.61", f"10.20.1.{h}", 769) for h in range(1, 30)], t)        # 3 * 256 + 1: host unreachable
    eng.run_rules(t + 2)
    assert not eng.alarms and not eng.live
    _feed(s, eng, [m("10.20.2.9", f"10.20.1.{h}", 2048) for h in range(1, 30)], t)           # 8 * 256: ping
    eng.run_rules(t + 2)
    assert set(eng.alarms) == {("horizontal_scan", "10.20.2.9")}
    own = [e for e in eng.host("10.20.2.9", 1440, now=t + 3)["events"] if e["kind"] == "alarm"] if hasattr(eng, "host") else []
    assert len(own) <= 1


def test_the_protocol_is_shown_for_every_window(env):
    s, st, eng = env
    base = 1_700_000_000 - 1_700_000_000 % 1800
    for m in range(70):                                       # longer than the one-minute archive is kept
        now = base + m * 60
        eng.live_ts = now
        eng.add_flow(Flow("10.20.2.5", "10.20.1.4", 21116, "UDP", 90_000, 3), now + 1)
        eng.add_flow(Flow("10.20.2.5", "10.20.1.4", 21116, "6", 90_000, 1), now + 1)      # some devices send the number
        eng.add_flow(Flow("10.20.2.5", "10.20.1.4", 2048, "ICMP", 90_000, 1), now + 1)
        eng.roll(now + 60)
    end = base + 70 * 60
    for window in (10, 69, 300):
        h = eng.host("10.20.1.4", window, now=end)
        assert {x["port"]: x["protos"] for x in h["ports"]} == {21116: ["TCP", "UDP"], 2048: ["ICMP"]}, window
        assert h["peers"][0]["protos"]["21116"] == ["TCP", "UDP"]
        assert eng.graph(window, now=end)["edges"][0]["protos"]["2048"] == ["ICMP"]

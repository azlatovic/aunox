from app.engine import Engine
from app.parse import Flow, flow_from_netflow

from test_core import env  # noqa: F401  (fixture)

T = 1_700_000_000
C, S = "10.20.2.23", "10.20.1.53"


def scan(eng, src, dst, ports, t=T):
    for p in ports:
        eng.add_flow(Flow(src, dst, p, "TCP", 60, 1, 1), t)
    eng.run_rules(t + 1)
    return [a for a in eng.alarms.values() if a["rule"] == "vertical_scan" and a["src"] == src]


def test_ftp_data_connections_are_no_scan(env):
    _, _, eng = env
    eng.add_flow(Flow(C, S, 21, "TCP", 9000, 3, 0), T)
    assert not scan(eng, S, C, range(42000, 42040)) and not scan(eng, C, S, range(55600, 55640))
    eng.add_flow(Flow(S, C, 44092, "TCP", 90000, 1, 0), T)            # data, read the wrong way round
    assert {k[:3] for k in eng.live} == {(C, S, 21)}
    assert scan(eng, C, S, range(20, 60))                             # low ports are a scan even so
    assert scan(eng, S, "10.20.2.99", range(42000, 42040), T + 5)     # and so is anybody else


def test_nfs_answers_are_no_scan(env):
    s, _, eng = env
    m = {"_nf_src_address": S, "_nf_dst_address": C, "_nf_src_port": 111, "_nf_dst_port": 680, "_nf_proto_name": "TCP", "_nf_bytes": 900, "_nf_tcp_flags": 27}
    parse = lambda **k: flow_from_netflow({**m, **k}, s.is_internal, set(), set())
    for f in (parse(), parse(_nf_src_port=2049), parse(_nf_src_address=C, _nf_dst_address=S, _nf_src_port=680, _nf_dst_port=2049)):
        assert (f.src, f.dst) == (C, S) and f.port in (111, 2049)
        eng.add_flow(f, T)
    assert not scan(eng, S, C, range(600, 700))
    eng.add_flow(Flow(S, C, 828, "TCP", 900, 1, 0), T)
    assert (C, S, 2049, "TCP") in eng.live and not any(k[2] == 828 for k in eng.live)
    assert scan(eng, S, C, range(8000, 8040))


def test_probing_port_21_opens_nothing(env):
    _, _, eng = env
    eng.add_flow(Flow(C, S, 21, "TCP", 60, 1, 1), T)                  # refused or half open
    eng.add_flow(Flow(C, S, 21, "TCP", 450, 2, 0), T)                 # opened and closed
    assert not eng.related.pairs and scan(eng, C, S, range(40000, 40040))


def test_session_seen_after_its_data(env):
    s, _, eng = env
    assert scan(eng, S, C, range(42000, 42040))
    eng.add_flow(Flow(C, S, 21, "TCP", 9000, 1, 0), T + 30)
    assert not eng.alarms
    eng.save_routing(T + 40)
    again = Engine(eng.s, eng.store)
    assert again.related.covers(S, C, 42000)
    again.related.forget(T + 9 * 86400)
    assert not again.related.pairs

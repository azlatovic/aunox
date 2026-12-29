import struct

from app.config import Settings
from app.engine import Engine
from app.parse import Flow
from app.rdns import build_query, parse_a
from app.services import FQDN, Services
from app.store import Store


def _name(n):
    return b"".join(bytes([len(p)]) + p.encode() for p in n.split(".")) + b"\x00"


def test_parse_a_follows_cname():
    q = build_query(7, "cloud.example.com", 1)[12:]
    c = _name("host.example.net")
    msg = struct.pack(">HHHHHH", 7, 0x8180, 1, 2, 0, 0) + q
    msg += b"\xc0\x0c" + struct.pack(">HHIH", 5, 1, 300, len(c)) + c
    msg += c + struct.pack(">HHIH", 1, 1, 60, 4) + bytes([203, 0, 113, 61])
    assert parse_a(msg, 7) == ("ok", ["203.0.113.61"], 60)
    assert parse_a(msg, 8)[0] == "fail"


def test_fqdn():
    assert FQDN.fullmatch("cloud.example.com") and not FQDN.fullmatch("cloud") and not FQDN.fullmatch("http://a.b/c")
    assert not FQDN.fullmatch("10.0.0.1")


def test_service_is_named_and_never_folded(tmp_path):
    (tmp_path / "aunox.yaml").write_text("{}\n")
    s = Settings(tmp_path / "aunox.yaml")
    st = Store(tmp_path / "aunox.db", s["archives"], s.is_internal)
    eng = Engine(s, st)
    s.data["services"] = [{"name": "cloud.example.com", "label": ""}, {"name": "shop.example.com", "label": "Shop"}]
    svc = eng.services = Services(st, s)
    svc.addr = {"cloud.example.com": {"203.0.113.61": 1, "10.20.1.4": 1}, "shop.example.com": {"10.20.1.4": 1}}
    svc.rebuild()
    t = 1_700_000_000
    for i in range(60):                                   # 60 busier Internet addresses
        eng.add_flow(Flow("10.20.2.5", f"198.51.100.{i + 1}", 443, "TCP", 10 ** 6, 1, 0), t)
    eng.add_flow(Flow("10.20.2.7", "203.0.113.61", 443, "TCP", 500, 1, 0), t)
    eng.add_flow(Flow("10.20.2.8", "10.20.1.4", 443, "TCP", 500, 1, 0), t)
    for view in ("top", "net16"):
        n = {x["ip"]: x for x in eng.graph(30, now=t + 5, inet=view)["nodes"]}
        assert n["203.0.113.61"]["name"] == "cloud.example.com"
        assert n["10.20.1.4"]["name"] == "cloud.example.com +1" and n["10.20.1.4"]["svc"] == ["cloud.example.com", "Shop"]
    assert "203.0.113.61" in eng.protected()
    assert [p["ip"] for p in eng.host("203.0.113.61", 60, now=t + 5)["peers"]] == ["10.20.2.7"]
    s.data["services"][0].update(skip=["203.0.113.61"], ports=[8443])       # one address switched off, own port
    svc.rebuild()
    assert svc.names("203.0.113.61") == [] and svc.ports("10.20.1.4") == [80, 443, 8443]
    s.data["services"] = []
    svc.changed()
    assert eng.name_of("203.0.113.61") == "203.0.113.61"

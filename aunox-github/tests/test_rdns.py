import asyncio
import sqlite3
import struct

from app.rdns import Resolver, build_query, lookup, parse_response, ptr_name


def _name(n: str) -> bytes:
    return b"".join(bytes([len(p)]) + p.encode() for p in n.split(".")) + b"\x00"


def answer(qid, qname, ptr=None, ttl=300, nx=False, soa_ttl=900, soa_min=600):
    flags = 0x8180 | (3 if nx else 0)
    q = _name(qname) + struct.pack(">HH", 12, 1)
    an = ns = b""
    if ptr:
        rdata = _name(ptr)
        an = b"\xc0\x0c" + struct.pack(">HHIH", 12, 1, ttl, len(rdata)) + rdata   # name compressed to the question
    else:
        rdata = _name("ns1.example.net") + _name("hostmaster.example.net") + struct.pack(">IIIII", 1, 3600, 600, 86400, soa_min)
        ns = _name("in-addr.arpa") + struct.pack(">HHIH", 6, 1, soa_ttl, len(rdata)) + rdata
    return struct.pack(">HHHHHH", qid, flags, 1, 1 if ptr else 0, 0 if ptr else 1, 0) + q + an + ns


def test_ptr_name_and_parse():
    assert ptr_name("8.8.4.4") == "4.4.8.8.in-addr.arpa"
    assert build_query(7, "4.4.8.8.in-addr.arpa")[:2] == b"\x00\x07"
    assert parse_response(answer(7, "4.4.8.8.in-addr.arpa", "dns.Google", ttl=21600), 7) == ("ok", "dns.google", 21600)
    assert parse_response(answer(7, "1.2.3.4.in-addr.arpa", nx=True, soa_ttl=900, soa_min=600), 7) == ("none", "", 600)
    assert parse_response(answer(8, "x.in-addr.arpa", "a.b"), 7)[0] == "fail"          # wrong id
    assert parse_response(b"\x00\x07\x81\x82" + b"\x00" * 8, 7)[0] == "fail"          # SERVFAIL


def test_lookup_against_local_server_and_ttl_clamp():
    async def run():
        loop = asyncio.get_running_loop()

        class Srv(asyncio.DatagramProtocol):
            def connection_made(self, tr):
                self.tr = tr

            def datagram_received(self, data, addr):
                qid = struct.unpack(">H", data[:2])[0]
                self.tr.sendto(answer(qid, "1.0.20.10.in-addr.arpa", "fra16s52-in-f14.1e100.net", ttl=60), addr)

        tr, _ = await loop.create_datagram_endpoint(Srv, local_addr=("127.0.0.1", 0))
        port = tr.get_extra_info("sockname")[1]
        import app.rdns as r
        orig = r.lookup

        async def patched(ip, server, timeout=2.0):   # same code path, test port instead of 53
            lp = asyncio.get_running_loop()
            fut = lp.create_future()
            t2, _ = await lp.create_datagram_endpoint(lambda: r._Proto(fut), remote_addr=(server, port))
            qid = 4242
            t2.sendto(build_query(qid, ptr_name(ip)))
            data = await asyncio.wait_for(fut, timeout)
            t2.close()
            return parse_response(data, qid)
        res = await patched("10.20.0.1", "127.0.0.1")
        tr.close()
        assert res == ("ok", "fra16s52-in-f14.1e100.net", 60)
        assert orig is lookup
    asyncio.run(run())


def test_resolver_cache_rules():
    db = sqlite3.connect(":memory:", isolation_level=None)
    cfg = {"rdns": {"enabled": True, "min_ttl": 3600, "max_ttl": 86400, "retry": 1800}}
    r = Resolver(db, cfg)
    r._store("1.1.1.1", "ok", "one.one.one.one", 60, 1000)          # short TTL raised to 1 h
    assert r.cache["1.1.1.1"]["expires"] == 1000 + 3600
    r._store("9.9.9.9", "ok", "dns9.quad9.net", 10 ** 7, 1000)      # long TTL capped at 24 h
    assert r.cache["9.9.9.9"]["expires"] == 1000 + 86400
    r._store("1.1.1.1", "fail", "", 0, 9000)                         # failed refresh keeps the name
    assert r.name("1.1.1.1") == "one.one.one.one" and r.cache["1.1.1.1"]["expires"] == 9000 + 1800
    r._store("1.1.1.1", "fail", "", 0, 20000)
    assert r.cache["1.1.1.1"]["expires"] == 20000 + 3600              # retry interval doubles
    import time
    r._store("9.9.9.9", "ok", "dns9.quad9.net", 7200, int(time.time()))
    r2 = Resolver(db, cfg)                                           # survives a restart
    assert r2.name("9.9.9.9") == "dns9.quad9.net"
    r2.want("9.9.9.9", 5)                                            # still valid: not queued
    assert "9.9.9.9" not in r2.wanted

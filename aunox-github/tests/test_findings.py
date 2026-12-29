from app.findings import finding_from_message
from test_core import env  # noqa: F401 (fixture)


def msg(kind="new_template", host="mail", score=0.85, **kw):
    m = {"version": "1.1", "host": host, "short_message": f"{kind} on {host}", "_anomaly_detector": "graylog-anomaly",
         "_anomaly_type": kind, "_anomaly_score": score, "_anomaly_learning": "false", "_severity": "error",
         "_template": "disk <*> failed", "_sample_message": "disk sda failed"}
    m.update({"_" + k: v for k, v in kw.items()})
    return finding_from_message(m)


def test_findings_are_linked_marked_and_dismissed(env):
    s, st, eng = env
    f, t = eng.findings, 1_700_000_000
    assert finding_from_message({"_graph_kind": "login"}) is None
    f.add(msg(source_ip="10.20.1.4"), t)                         # the address the logs come from
    f.add(msg(source_ip="10.20.1.4"), t + 60)                    # the same again: counted, not repeated
    f.add(msg(host="web.example.com"), t)                        # not linked yet
    f.add(msg(host="quiet", score=0.4, source_ip="10.20.1.6"), t)
    f.add(msg(host="young", anomaly_learning="true", source_ip="10.20.1.7"), t)
    g = eng.graph(60, now=t + 100)
    n = {x["ip"]: x for x in g["nodes"]}
    assert n["10.20.1.4"]["finds"] == 1 and n["10.20.1.4"]["name"] == "mail"
    assert "10.20.1.7" not in [x["ip"] for x in g["findings"]] and "10.20.1.6" not in [x["ip"] for x in g["findings"]]
    assert [x["count"] for x in g["findings"] if x["source"] == "mail"] == [2]
    assert [x["ip"] for x in g["findings"] if x["source"] == "web.example.com"] == [""]
    eng.touch_host("10.20.1.8", t, "DHCP lease", "WEB", "dhcp")   # a host with that name appears
    f._ips.clear()
    assert f.ip_of("web.example.com") == ("10.20.1.8", "name")
    s.data["log_sources"] = {"web.example.com": "10.20.1.9"}      # by hand beats everything
    f._ips.clear()
    assert f.ip_of("web.example.com") == ("10.20.1.9", "manual")
    assert [x["learning"] for x in eng.host("10.20.1.7", 60, now=t + 100)["findings"]] == [1]
    assert f.dismiss(t + 200, ip="10.20.1.4") == 1
    assert "mail" not in [x["source"] for x in f.marked(0)]
    f.add(msg(source_ip="10.20.1.4"), t + 300)                   # it happened again after the dismissal
    assert [x["count"] for x in f.marked(0) if x["source"] == "mail"] == [1]


def test_silence_ends_and_rows_survive_a_restart(env):
    from app.findings import Findings
    s, st, eng = env
    f, t = eng.findings, 1_700_000_000
    f.add(msg("volume_drop", source_ip="10.20.1.4"), t)
    assert len(f.marked(0)) == 1
    f.add(msg("volume_restored", score=0.3), t + 600)
    assert not f.marked(0) and f.for_host("10.20.1.4")[0]["ended"] == t + 600
    f.add(msg("heartbeat", host="graylog-anomaly", detector_version="0.5", phase="active"), t + 700)
    g = Findings(st, s, eng)
    assert len(g.rows) == 1 and g.status()["version"] == "0.5" and g.ip_of("mail")[0] == "10.20.1.4"
    g.prune(t + 8 * 86400)
    assert not g.rows

import json

from app.outputs import Outputs
from app.parse import event_from_message
from test_core import env  # noqa: F401 (fixture)

P = "_winlogbeat_winlog_event_data_"


def win(code="4625", host="FS-1", ip="10.20.2.9", user="Anna", typ="3", sub="0xc000006a"):
    return event_from_message({"host": host, "message": "x", "_winlogbeat_event_code": code, P + "IpAddress": ip,
                               P + "TargetUserName": user, P + "LogonType": typ, P + "SubStatus": sub})


def test_windows_and_nextcloud_logins_are_read():
    e = win(sub="0xC0000064")
    assert (e.ok, e.src, e.user, e.method, e.name, e.extra["reason"]) == (False, "10.20.2.9", "anna", "Windows network", "FS-1", "no such user")
    assert win(user="PC-7$") is None and win("4624", ip="-") is None and win("4688") is None
    assert win("4771", ip="::ffff:10.20.2.9").src == "10.20.2.9"
    n = {"host": "cloud", "_application_name": "NextcloudAudit", "_aunox_from": "10.20.1.7",
         "message": json.dumps({"remoteAddr": "198.51.100.4", "message": 'Login failed: "bob"'})}
    e = event_from_message(n)
    assert (e.ok, e.src, e.target, e.user) == (False, "198.51.100.4", "10.20.1.7", "bob")


def fails(eng, t, ips, host, user="admin"):
    for i, ip in enumerate(ips):
        eng.add_event(win(host=host, ip=ip, user=user), t + i)


def test_account_attacked_from_many_addresses_per_site(env):
    s, _, eng = env
    s.data["networks"] = [{"cidr": "10.20.1.0/24", "name": "Alfa - servers"}, {"cidr": "10.20.2.0/24", "name": "Alfa - office"},
                          {"cidr": "10.30.1.0/24", "name": "Beta LAN", "site": "Beta"}]
    s.save()
    s.data["log_sources"] = {"fs-1": "10.20.1.4", "dc-1": "10.20.1.5", "beta-fs": "10.30.1.4"}
    assert (s.site_of("10.20.2.9"), s.site_of("10.30.1.4"), s.site_of("192.168.5.5")) == ("Alfa", "Beta", "")
    eng.outputs = Outputs(s, eng.store)
    s.data["outputs"]["webhook"].update(enabled=True, url="http://127.0.0.1:9/x", min_level=2)
    msgs = []
    eng.outputs.put = lambda out, m: msgs.append(m)
    t = 1_700_000_000
    fails(eng, t, ["203.0.113.1", "203.0.113.2"], "FS-1")
    fails(eng, t + 60, ["203.0.113.3", "203.0.113.4", "203.0.113.5"], "BETA-FS")      # another company: not the same account
    eng.run_rules(t + 70)
    assert not eng.alarms
    fails(eng, t + 100, ["203.0.113.3", "203.0.113.4", "203.0.113.5"], "DC-1", user="ALFA\\Admin")
    eng.run_rules(t + 110)
    view = eng.alarms_view(0, now=t + 110)
    assert {a["rule"] for a in view} == {"account_attack"} and len(view) == 5 and {a["site"] for a in view} == {"Alfa"}
    assert view[0]["detail"]["sources"] == 5 and view[0]["mitre"][0]["id"] == "T1110.001"
    assert len(msgs) == 1 and msgs[0]["target_site"] == "Alfa" and "Account admin attacked from 5 addresses" in msgs[0]["text"]
    eng.run_rules(t + 120)
    eng.run_rules(t + 1500)                                     # quiet: closed, and old evidence does not open it again
    eng.run_rules(t + 1510)
    assert not eng.alarms and len(msgs) == 1
    assert eng.dismiss_source("203.0.113.1", t + 1600) == 5     # one attack, dismissed as one


def test_server_known_only_by_name_and_ordinary_windows_logins(env):
    s, st, eng = env
    t = 1_700_000_000
    eng.add_event(win("4624"), t)
    assert not st.db.execute("SELECT count(*) FROM events WHERE kind='login_ok'").fetchone()[0]      # nothing failed before
    for i in range(4):
        eng.add_event(win(host="LONE-SRV"), t + i)
    eng.run_rules(t + 5)
    a = eng.alarms_view(0, now=t + 6)[0]
    assert a["targets"] == {"?": 4} and a["detail"]["target_names"] == ["LONE-SRV"]
    assert "?" not in {n["ip"] for n in eng.graph(60, now=t + 10)["nodes"]} and "?" not in eng.hosts
    assert "LONE-SRV" in [x["source"] for x in eng.findings.status()["sources"]]
    eng.add_event(win("4624", host="LONE-SRV"), t + 8)
    assert st.db.execute("SELECT count(*) FROM events WHERE kind='login_ok'").fetchone()[0] == 1

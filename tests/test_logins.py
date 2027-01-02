import json
import time

from app import mitre
from app.ingest import handle_event, render_vector_config
from app.outputs import Outputs
from app.parse import event_from_message
from app.web import request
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


def sql(user="aunox-test", why="Reason: Could not find a login matching the name provided.", client="10.20.2.9", code="18456", app="MSSQL$BASE2", host="DB-1", frm="10.20.1.6"):
    return event_from_message({"host": host, "message": f"Login failed for user '{user}'. {why} [CLIENT: {client}]", "_winlogbeat_event_code": code,
                               "_winlogbeat_winlog_provider_name": app, "_aunox_from": frm, P + "param1": user, P + "param2": why, P + "param3": f"[CLIENT: {client}]"})


def test_sql_server_logins(env):
    s, st, eng = env
    e = sql()
    assert (e.ok, e.src, e.target, e.user, e.method, e.name, e.extra["reason"]) == (False, "10.20.2.9", "10.20.1.6", "aunox-test", "MSSQL", "DB-1", "no such user, instance BASE2")
    assert sql(app="OtherProgram") is None and sql(code="17000") is None
    assert sql(client="<local machine>").src == "" and sql(client="127.0.0.1").src == "" and sql(client="fd00::7").src == "fd00::7"
    assert sql(why="Reason: Password did not match that for the login provided.", app="MSSQLSERVER").extra["reason"] == "wrong password"
    assert sql(why="Reason: Failed to open the explicitly specified database 'shop'.").ok is None
    bare = event_from_message({"host": "DB-1", "message": "Login failed for user 'sa'. Reason: x. [CLIENT: 10.20.2.9]", "_EventID": 18456, "_SourceName": "MSSQLSERVER"})
    assert (bare.user, bare.src) == ("sa", "10.20.2.9")                              # NXLog, without the parameters
    t = 1_700_000_000
    eng.add_event(sql(code="18454"), t)
    assert not st.db.execute("SELECT count(*) FROM events WHERE kind='login_ok'").fetchone()[0]      # programs log in all day
    for i in range(4):
        eng.add_event(sql(why="Reason: Failed to open the explicitly specified database 'shop'."), t + i)
    eng.run_rules(t + 5)
    assert not eng.alarms
    for i in range(3):
        eng.add_event(sql(user="sa"), t + 10 + i)
    eng.run_rules(t + 15)
    a = eng.alarms_view(0, now=t + 16)[0]
    assert a["rule"] == "failed_logins" and a["src"] == "10.20.2.9" and a["targets"] == {"10.20.1.6": 3}
    assert any("Failed MSSQL login of sa from" in x["text"] for x in st.events_for("10.20.1.6", t, 10))


def test_vector_lets_through_every_event_the_parser_knows():
    import re
    from pathlib import Path
    root = Path(__file__).parent.parent
    code = (root / "app" / "parse.py").read_text()
    known = {c for group in re.findall(r"code not in \(([^)]*)\)", code) for c in re.findall(r"\d+", group)}
    passed = set(re.findall(r'code == "(\d+)"', (root / "vector" / "vector.yaml.tmpl").read_text()))
    assert known == passed and "18456" in known


def beat(app, text, **k):
    return event_from_message({"host": "SRV", "message": text, "_filebeat_aunox_app": app, "_aunox_from": "10.20.1.6", **k})


def test_iis_logins():
    line = "2026-12-30 09:01:02 {s} GET /owa/ - 443 {u} {c} Mozilla/5.0+(X) - 401 {sub} {w} 15"
    iis = lambda s="10.20.1.7", u="ALFA\\bob", c="10.20.2.9", sub=1, w=1326, tail="": beat("iis", line.format(s=s, u=u, c=c, sub=sub, w=w) + tail)
    e = iis()
    assert (e.ok, e.src, e.target, e.user, e.method, e.extra["reason"]) == (False, "10.20.2.9", "10.20.1.7", "alfa\\bob", "IIS", "wrong user or password, /owa/")
    assert e.extra["at"] == 1798621262
    assert iis(w=2148074252).ok is False                                              # NTLM with a wrong password
    assert iis(w=2148074254) is None and iis(sub=2, w=5) is None                     # ordinary steps of Windows authentication
    assert iis(tail=" 198.51.100.7,+203.0.113.5").src == "203.0.113.5"              # a proxy of ours adds what it saw at the end
    assert iis(c="198.51.100.9", tail=" 10.0.0.1").src == "198.51.100.9"            # anybody can send that header
    assert iis(tail=" -").src == "10.20.2.9" and iis(u="-").user == "" and iis(c="::1").src == ""
    assert beat("iis", "#Fields: date time s-ip") is None and beat("other", line) is None


def test_postgresql_logins():
    pg = lambda text, **k: beat("postgresql", text, **k)
    e = pg('2026-12-30 10:00:00.123 UTC [4711] 10.20.2.9 app@shop FATAL:  password authentication failed for user "app"')
    assert (e.ok, e.src, e.target, e.user, e.method, e.extra["reason"]) == (False, "10.20.2.9", "10.20.1.6", "app", "PostgreSQL", "wrong user or password")
    assert pg('10:00:00 UTC 10.20.2.9(50123) FATAL:  password authentication failed for user "a"').src == "10.20.2.9"          # %r
    assert pg('10:00:00 UTC fd00::7 FATAL:  password authentication failed for user "a"').src == "fd00::7"
    assert pg('2026-12-30 10:00:00.123 UTC [4711] app@shop FATAL:  password authentication failed for user "app"').src == ""   # no %h
    e = pg('x FATAL:  no pg_hba.conf entry for host "198.51.100.4", user "postgres", database "postgres", no encryption')
    assert (e.src, e.user, e.extra["reason"]) == ("198.51.100.4", "postgres", "not allowed by pg_hba.conf")
    assert pg('[local] FATAL:  role "bob" does not exist').user == "bob"
    assert pg('FATAL:  the database system is starting up') is None
    assert event_from_message({"host": "db", "_application_name": "postgres", "message": '10.20.2.9 FATAL:  password authentication failed for user "x"'}).src == "10.20.2.9"


def test_old_events_of_a_new_collector_raise_nothing(env):
    s, st, eng = env
    t = 1_700_000_000
    for i in range(5):
        eng.add_event(event_from_message({"host": "FS-1", "message": "x", "timestamp": t - 7200, "_winlogbeat_event_code": "4625", P + "IpAddress": "10.20.2.9",
                                          P + "TargetUserName": "anna", P + "LogonType": "3"}), t + i)
    eng.run_rules(t + 6)
    assert not eng.alarms and not st.db.execute("SELECT count(*) FROM events WHERE kind='login_fail'").fetchone()[0]


def test_the_pack_with_the_applications():
    import re
    from pathlib import Path

    import yaml
    from app import packs
    p = packs.apps_pack()
    data = {k: [e for e in p["entities"] if e["type"]["name"] == k] for k in ("sidecar_collector", "sidecar_collector_configuration")}
    assert len(p["entities"]) == 7 and p["parameters"] == [] and len({e["id"] for e in p["entities"]}) == 7
    ids = {e["id"] for e in data["sidecar_collector"]}
    files = {f.stem for f in (Path(__file__).parent.parent / "graylog" / "sidecar").glob("*.yml")}
    assert files == set(packs.APPS)
    for e in data["sidecar_collector_configuration"]:
        text = e["data"]["template"]["@value"]
        assert e["data"]["collector_id"]["@value"] in ids
        c = yaml.safe_load(re.sub(r"\$\{[^}]*\}", "X", text))
        assert c["output.logstash"]["hosts"] == ["X:5044"] and ("winlogbeat" in c) != ("filebeat.inputs" in c)
        for pat in (c.get("filebeat.inputs") or [{}])[0].get("include_lines", []):
            re.compile(pat)


# ---- web pages on IIS
T = 1_798_880_000
BOT, OFFICE, WEB = "203.0.113.66", "198.51.100.7", "10.20.1.31"


def line(at, method, path, status, src=BOT, sub=0, win=0):
    t = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(at))
    return {"host": "WEB1", "_filebeat_aunox_app": "iis", "_aunox_from": "10.20.9.31",
            "message": f"{t} {WEB} {method} {path} - 443 - {src} Mozilla/5.0+(Windows+NT+10.0) https://x.example/ {status} {sub} {win} 812 640 15"}


def rules(eng, now):
    eng.run_rules(now)
    return {(a["rule"], a["src"]): a for a in eng.alarms_view(0, now=now)}


def test_the_collector_takes_the_right_lines():
    import re
    from pathlib import Path

    import yaml
    text = (Path(__file__).parent.parent / "graylog/sidecar/aunox-iis.yml").read_text()
    f = yaml.safe_load(re.sub(r"\$\{[^}]*\}", "X", text))["filebeat.inputs"][0]
    hit = lambda what, text: any(re.search(w, text) for w in f[what])      # noqa: E731
    taken = lambda *a, **k: hit("include_lines", line(T, *a, **k)["message"]) and not hit("exclude_lines", line(T, *a, **k)["message"])      # noqa: E731
    for a in (("POST", "/Prijava/LogIn", 200), ("POST", "/api/v1/auth/login", 401), ("GET", "/wp-admin/x.php", 404), ("POST", "/xmlrpc.php", 404)):
        assert taken(*a), a
    assert taken("GET", "/", 401, sub=1, win=1326)
    for a in (("GET", "/Prijava/LogIn", 200), ("POST", "/cart", 200), ("GET", "/", 200), ("GET", "/", 401), ("GET", "/img/A.PNG", 404), ("GET", "/x.pdf", 404)):
        assert not taken(*a), a


def test_a_line_of_iis():
    assert request(line(T, "POST", "/Account/Login", 200)) == (T, WEB, "POST", "/Account/Login", BOT, 200)
    short = {"_filebeat_aunox_app": "iis", "message": f"2026-12-30 09:01:02 {WEB} GET /a - 443 - ::1 - - 404 0 2 15"}
    assert request(short) is None and request({"message": line(T, "GET", "/", 200)["message"]}) is None


def test_a_page_that_answers_401(env):
    s, st, eng = env
    for i in range(3):
        handle_event(eng, line(T + i, "POST", "/api/auth/login", 401), T + 60)
    a = rules(eng, T + 61)[("failed_logins", BOT)]
    assert a["level"] == 2 and a["count"] == 3 and a["targets"] == {WEB: 3} and not a["detail"].get("why")
    handle_event(eng, line(T + 5, "POST", "/API/auth/login", 200), T + 62)        # three times wrong, then right: a person
    assert rules(eng, T + 63)[("failed_logins", BOT)]["level"] == 2
    for i in range(6):
        handle_event(eng, line(T + 10 + i, "POST", "/api/auth/login", 401), T + 70 + i)
    rules(eng, T + 77)
    handle_event(eng, line(T + 20, "POST", "/api/auth/login", 200), T + 80)       # nine times wrong, then right
    a = rules(eng, T + 81)[("failed_logins", BOT)]
    assert (a["level"], a["detail"]["why"]) == (4, "guessed")
    # an ordinary day: nobody is noted down, and such a page is never counted by attempts
    for i in range(30):
        handle_event(eng, line(T + i, "POST", "/api/auth/login", 200, OFFICE), T + 90)
    assert not [k for k in rules(eng, T + 91) if k[1] == OFFICE] and not [e for e in st.events_for(OFFICE, 0) if e["kind"] != "restart"]
    handle_event(eng, line(T - 9000, "POST", "/api/auth/login", 401, "203.0.113.67"), T + 90)      # long over
    assert not [e for e in st.events_for("203.0.113.67", 0) if e["kind"] != "restart"]


def test_a_form_that_always_answers_200(env):
    s, st, eng = env
    s.data["web"]["login_paths"] = ["/Prijava/*"]
    for i in range(9):
        handle_event(eng, line(T, "POST", "/prijava/login", 200), T + 30)            # all in one second
    assert not rules(eng, T + 31)
    handle_event(eng, line(T + 200, "POST", "/Prijava/LogIn", 302), T + 230)
    a = rules(eng, T + 231)[("web_logins", BOT)]
    assert a["level"] == 2 and a["count"] == 10 and a["detail"]["paths"] == ["/prijava/login", "/Prijava/LogIn"]
    assert [m["id"] for m in a["mitre"]] == ["T1110"]
    handle_event(eng, line(T + 201, "POST", "/prijava/login", 200), T + 235)
    assert rules(eng, T + 236)[("web_logins", BOT)]["count"] == 11                   # only what is new is added
    assert rules(eng, T + 240)[("web_logins", BOT)]["count"] == 11
    for i in range(12):
        handle_event(eng, line(T + i * 60, "POST", "/prijava/login", 200, OFFICE), T + 800)      # an office, over 11 minutes
    assert ("web_logins", OFFICE) not in rules(eng, T + 801)


def test_looking_for_pages(env):
    s, st, eng = env
    for i in range(40):
        handle_event(eng, line(T, "GET", f"/img/{i}.png", 404, OFFICE), T + 5)       # a page that lost its pictures
        handle_event(eng, line(T, "GET", "/old", 404, OFFICE), T + 5)
    for i in range(20):
        handle_event(eng, line(T + i, "GET", f"/backup{i}.zip", 404), T + 30)
    a = rules(eng, T + 31)
    assert list(a) == [("web_scan", BOT)] and a[("web_scan", BOT)]["level"] == 1 and len(a[("web_scan", BOT)]["detail"]["paths"]) == 8
    assert mitre.ids("web_scan", False) == ["T1595.003"] and mitre.ids("web_scan", True) == ["T1046"]
    for i in range(3):
        handle_event(eng, line(T + 40, "POST", "/login", 401), T + 50)
    assert max(x["level"] for x in rules(eng, T + 51).values()) == 2                 # from the Internet both are daily bread

    class Names:
        cache: dict = {}
        def want(self, ip, w): pass
        def name(self, ip): return "crawl-1.googlebot.com"
    eng.rdns = Names()
    for i in range(30):
        handle_event(eng, line(T + 60, "GET", f"/shop/{i}", 404, "203.0.113.70"), T + 70)
    assert ("web_scan", "203.0.113.70") not in rules(eng, T + 71)


def test_proposals_and_vector(env):
    s, st, eng = env
    for _ in range(3):
        handle_event(eng, line(T, "POST", "/Prijava/LogIn", 200), T + 1)
    handle_event(eng, line(T, "GET", "/Prijava/LogIn", 200), T + 1)
    assert eng.web.proposals() == [{"path": "/prijava/login", "count": 3}]
    s.data["web"]["login_paths"].append("/Prijava/LogIn")
    assert eng.web.proposals() == []
    text = render_vector_config(s, 8090, "detector:12210")
    assert '" POST "' in text and '" 404 "' in text and text.count('filebeat_aunox_app == "iis"') == 2
    # Windows authentication is read as before, and not twice
    handle_event(eng, line(T, "POST", "/login", 401, sub=1, win=1326), T + 1)
    assert len([e for e in st.events_for(WEB, 0) if e["kind"] == "login_fail"]) == 1

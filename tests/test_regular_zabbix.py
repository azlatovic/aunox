import json
import shutil
import subprocess

import yaml

from app.ingest import handle_event, render_vector_config
from app.zabbix import media_type
from test_core import env  # noqa: F401 (fixture)

T = 1_700_000_040 - 1_700_000_040 % 60
PC, CC, TV = "10.20.1.5", "203.0.113.9", "10.20.1.7"


def run(reg, start, minutes, contacts):
    """contacts: minute -> [(src, dst, port, bytes)]; checked every ten minutes like in the engine"""
    for m in range(minutes):
        ts = start + m * 60
        live = {(s, d, p, "TCP"): [1, b] for s, d, p, b in contacts(m)}
        reg.minute(ts, live, {})
        if m % 10 == 9:
            reg.check(ts)
    return start + minutes * 60


def test_regular_contacts(env):
    s, st, eng = env
    reg = eng.regular
    reg.since = T - 8 * 86400                                                   # learning is over

    def traffic(m):
        out = []
        if m % 5 == 0 or m % 35 == 6:                                            # every five minutes, now and then one more
            out.append((PC, CC, 443, 1800 + m % 7 * 20))
        if m % 7 in (0, 2, 3):                                                  # a person
            out.append((PC, "203.0.113.20", 443, 9000 * (1 + m % 11)))
        if m % 5 == 1:
            out += [("10.20.1.8", "203.0.113.30", 443, 500), ("10.20.1.9", "203.0.113.30", 443, 500)]      # many use it
            out.append(("10.20.1.8", "203.0.113.31", 443, 5_000_000))            # much data
        out.append(("10.20.1.8", "203.0.113.32", 443, 300))                      # always open
        out.append((PC, "10.20.1.9", 22, 300))                                   # inside
        return out
    now = run(reg, T, 200, traffic)
    assert not reg.rows                                                         # not long enough yet
    now = run(reg, now, 100, traffic)
    assert list(reg.rows) == [(PC, CC, 443)] and reg.rows[(PC, CC, 443)]["every"] == 300 and not reg.rows[(PC, CC, 443)]["normal"]
    g = eng.graph(30, now=now)
    n = {x["ip"]: x for x in g["nodes"]}[PC]
    assert n["finds"] == 1 and n["find"]["type"] == "regular" and "443/tcp, every 5 min, about 2 KB" in n["find"]["text"]
    assert not any(x["source"] == PC for x in eng.findings.status()["sources"])
    f = eng.host(PC, 60, now=now)["findings"][0]
    eng.findings.dismiss(now, fid=f["id"])                                       # "Normal"
    assert reg.rows[(PC, CC, 443)]["normal"] == 1
    now = run(reg, now, 60, traffic)
    assert not [x for x in eng.findings.marked(0) if x["type"] == "regular"]
    assert eng.learned(PC)["regular"][0]["normal"] == 1
    reg.mark((PC, CC, 443), False)                                               # taken back: it is a finding again
    now = run(reg, now, 20, traffic)
    assert [x["type"] for x in eng.findings.marked(0)] == ["regular"]
    eng.findings.prune(now + 2 * 86400)                                          # it has stopped
    assert not eng.findings.marked(0)


def test_regular_contacts_of_the_learning_days_and_of_a_known_domain(env):
    s, st, eng = env
    reg = eng.regular
    reg.since = T

    class Names:
        cache: dict = {}
        def want(self, ip, w): pass
        def name(self, ip): return {"203.0.113.40": "a1.cloud.example.net", "203.0.113.41": "b7.cloud.example.net"}.get(ip, "")
    eng.rdns = Names()
    now = run(reg, T, 300, lambda m: [(TV, "203.0.113.40", 8883, 200)] if m % 4 == 0 else [])
    assert reg.rows[(TV, "203.0.113.40", 8883)]["normal"] == 1                   # learned
    later = T + 9 * 86400
    now = run(reg, later, 300, lambda m: [(TV, "203.0.113.41", 8883, 200), (TV, CC, 8883, 200)] if m % 4 == 0 else [])
    assert reg.rows[(TV, "203.0.113.41", 8883)]["normal"] == 1                   # the same service at another address
    assert [x["text"].split(",")[0] for x in eng.findings.marked(0)] == [CC]
    eng.rdns = None
    assert type(reg)(st, s, eng, now).rows == reg.rows                           # kept over a restart


def problem(event="71", status="problem", ip="10.20.1.4", severity=4, host="db1", name="Disk is full"):
    return {"version": "1.1", "host": host, "short_message": name, "_log_source": "zabbix", "_zabbix_eventid": event, "_zabbix_status": status,
            "_zabbix_severity": severity, "_zabbix_problem": name, "_zabbix_ip": ip}


def test_zabbix_problems(env):
    s, st, eng = env
    s.data["detector"]["enabled"] = False                                        # has nothing to do with it
    handle_event(eng, problem(), T)
    handle_event(eng, problem("72", severity=2, name="<b>CPU</b>"), T + 5)
    handle_event(eng, problem("73", ip="127.0.0.1", host="nobody"), T)           # Zabbix does not say where it is
    g = eng.graph(30, now=T + 5 * 3600)                                          # long after it began, and without traffic
    n = {x["ip"]: x for x in g["nodes"]}["10.20.1.4"]
    assert n["name"] == "db1" and n["probs"] == 2 and n["prob"] == {"severity": 4, "text": "Disk is full"} and "finds" not in n
    assert len(g["zabbix"]) == 3 and not g["findings"]
    assert [x["source"] for x in eng.findings.status()["sources"]] == ["nobody"]
    assert eng.findings.dismiss(T + 10, ip="10.20.1.4") == 0                     # "everything is normal" does not solve a problem
    handle_event(eng, problem(status="resolved"), T + 20)
    handle_event(eng, problem("99", status="resolved"), T + 20)                  # never heard of
    eng.findings.prune(T + 20 * 86400)
    assert [x["text"] for x in eng.findings.marked(0) if x["ip"]] == ["<b>CPU</b>"]


def test_media_type_for_zabbix(tmp_path):
    text = media_type("http://192.0.2.5:12203/gelf", "X-Aunox-Key", "k'ey")
    m = yaml.safe_load(text)["zabbix_export"]["media_types"][0]
    p = {x["name"]: x["value"] for x in m["parameters"]}
    assert p["key"] == "k'ey" and p["eventid"] == "{EVENT.ID}" and {x["operation_mode"] for x in m["message_templates"]} == {"PROBLEM", "RECOVERY"}
    node = shutil.which("node")
    if not node:
        return
    p.update(eventid="71", host="db1", ip="10.20.1.4", name='Disk "C:" is full', severity="4", source="0", update="0", value="1")
    stub = "var sent=[];function HttpRequest(){this.h=[];this.addHeader=function(x){this.h.push(x)};this.post=function(u,b){sent.push([u,this.h,JSON.parse(b)]);return ''};this.getStatus=function(){return STATUS}};var Zabbix={log:function(){}};"
    def js(params, status=202):
        code = stub.replace("STATUS", str(status)) + "var r;try{r=(function(value){" + m["script"] + "})(" + json.dumps(json.dumps(params)) + ")}catch(e){r='threw '+e}console.log(JSON.stringify([r,sent]))"
        return json.loads(subprocess.run([node, "-e", code], capture_output=True, text=True, check=True).stdout)
    r, sent = js(p)
    assert r == "OK" and sent[0][0] == "http://192.0.2.5:12203/gelf" and "X-Aunox-Key: k'ey" in sent[0][1]
    from app.zabbix import problem_from_message
    assert problem_from_message(sent[0][2]) == {"id": "71", "open": True, "severity": 4, "host": "db1", "ip": "10.20.1.4", "text": 'Disk "C:" is full'}
    assert problem_from_message(js({**p, "value": "0"})[1][0][2])["open"] is False
    assert js({**p, "update": "1"}) == ["OK", []]
    assert js(p, 401)[0].startswith("threw Not sent: Graylog answered 401")


def test_vector_lets_problems_through(env):
    s, _, _ = env
    text = render_vector_config(s, 8090, "detector:12210")
    assert text.count("zabbix_eventid") == 4                                    # to aunox, and not to the detector


def test_optional_sources_are_heard(env):
    s, st, eng = env
    assert eng.health(T)["heard"] == {}
    handle_event(eng, problem(), T)
    handle_event(eng, {"version": "1.1", "host": "db", "short_message": '2027-01-02 09:00:00.000 CET [7] 10.20.1.9 FATAL:  password authentication failed for user "x"',
                       "_filebeat_aunox_app": "postgresql", "_aunox_from": "10.20.1.4"}, T + 5)
    handle_event(eng, {"_log_source": "m365", "_event_group": "collector"}, T + 9)
    assert eng.health(T)["heard"] == {"zabbix": T, "postgresql": T + 5, "m365": T + 9}
    from app.engine import Engine
    assert Engine(s, st).heard == eng.heard                               # kept over a restart

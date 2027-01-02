import http.server
import json
import socket
import threading
import time

from app.outputs import Outputs
from app.parse import Event
from test_core import env  # noqa: F401 (fixture)


def wait(f):
    for _ in range(100):
        if f():
            return True
        time.sleep(0.03)
    return False


def fail(eng, src, t, ok=False):
    eng.add_event(Event(kind="login", src=src, target="10.20.1.4", user="root", method="ssh", ok=ok), t)


def test_alarms_are_sent_once_and_again_when_raised(env):
    s, store, eng = env
    got, codes = [], [500]                             # the first attempt fails

    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            code = codes.pop() if codes else 200
            if code == 200:
                got.append(body)
            self.send_response(code)
            self.end_headers()

        def log_message(self, *a):
            pass
    web = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=web.serve_forever, daemon=True).start()
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("127.0.0.1", 0))
    udp.settimeout(3)
    eng.outputs = Outputs(s, store, retry_s=0.05)
    t = int(time.time()) - 5
    for i in range(3):
        fail(eng, "185.220.101.7", t + i)
    eng.run_rules(t + 3)
    assert not store.outbox_waiting('graylog') and eng.outputs._thread is None      # both are off: nothing happens at all
    s.data["outputs"]["webhook"].update(enabled=True, url=f"http://127.0.0.1:{web.server_port}/x", min_level=2)
    s.data["outputs"]["graylog"].update(enabled=True, host="127.0.0.1", port=udp.getsockname()[1], protocol="udp", min_level=4)
    for i in range(3):
        fail(eng, "185.220.101.8", t + i)
    eng.run_rules(t + 4)
    assert wait(lambda: len([m for m in got if m["source_ip"] == "185.220.101.8"]) == 1)
    fail(eng, "185.220.101.8", t + 5)
    eng.run_rules(t + 6)                                # still going on: not repeated
    fail(eng, "185.220.101.8", t + 7, ok=True)          # got in: raised to serious
    assert wait(lambda: [m["event"] for m in got if m["source_ip"] == "185.220.101.8"] == ["opened", "raised"])
    m = json.loads(udp.recv(9000))
    assert m["_aunox_level"] == 4 and m["level"] == 2 and "185.220.101.8" in m["short_message"]
    assert not any(k.startswith("_graph") for k in m)   # must not come back as an event
    web.shutdown()


def test_detector_switch(env):
    from test_findings import msg
    s, _, eng = env
    t = 1_700_000_000
    eng.findings.add(msg(source_ip="10.20.1.4"), t)
    s.data["detector"]["enabled"] = False
    eng.findings.add(msg(host="other", source_ip="10.20.1.5"), t)
    assert eng.findings.marked(0) == [] and eng.findings.for_host("10.20.1.4") == [] and not eng.findings.status()["enabled"]
    s.data["detector"]["enabled"] = True
    assert [x["source"] for x in eng.findings.marked(0)] == ["mail"]


def test_mitre_labels(env):
    from app import mitre
    s, _, eng = env
    t = 1_700_000_000
    for i in range(3):
        fail(eng, "185.220.101.9", t + i)
    eng.run_rules(t + 3)
    fail(eng, "185.220.101.9", t + 4, ok=True)
    a = eng.alarms_view(0, now=t + 5)[0]
    assert [m["id"] for m in a["mitre"]] == ["T1110.001", "T1078"]
    assert a["mitre"][0]["url"] == "https://attack.mitre.org/techniques/T1110/001/"
    assert mitre.ids("horizontal_scan", True) == ["T1046"] and mitre.ids("vertical_scan", False) == ["T1595"]


class Graylog:
    """A GELF HTTP input that asks for a key."""

    def __init__(self, key="", down=False):
        self.got, self.key, self.down = [], key, down
        me = self

        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                code = 503 if me.down else 401 if self.headers.get("X-Aunox-Key") != me.key else 202 if self.path == "/gelf" else 404
                if code == 202:
                    me.got.append(body)
                self.send_response(code)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *a):
                pass
        self.web = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.web.serve_forever, daemon=True).start()

    def alarms(self):
        return [m for m in self.got if m["_aunox_type"] == "alarm"]


def on(s, gl, **kw):
    s.data["outputs"]["graylog"].update({"enabled": True, "host": "127.0.0.1", "port": gl.web.server_port, "protocol": "http", "key": "k1", "min_level": 2, **kw})


def attack(eng, src, t):
    for i in range(3):
        fail(eng, src, t + i)
    eng.run_rules(t + 3)


def test_an_alarm_waits_until_graylog_has_it(env):
    s, store, eng = env
    gl, now = Graylog("k1", down=True), int(time.time())
    on(s, gl)
    eng.outputs = Outputs(s, store, retry_s=0.05)
    attack(eng, "185.220.101.8", now - 5)
    attack(eng, "185.220.101.9", now - 5)
    assert wait(lambda: eng.outputs.state["graylog"]["error"] == "HTTP 503") and store.outbox_waiting("graylog") == 2
    # aunox is restarted while Graylog is still down, and comes back with the wrong key
    eng.outputs._deliver = lambda out: None
    s.data["outputs"]["graylog"]["key"] = "old"
    gl.down = False
    again = Outputs(s, store, retry_s=0.05)
    again.start()
    assert wait(lambda: again.view()["graylog"]["error"] == "HTTP 401") and again.view()["graylog"]["waiting"] == 2 and not gl.got
    s.data["outputs"]["graylog"]["key"] = "k1"
    again.retry_now()
    assert wait(lambda: len(gl.alarms()) == 2) and not store.outbox_waiting("graylog")
    assert [m["_src_ip"] for m in gl.alarms()] == ["185.220.101.8", "185.220.101.9"]
    assert again.view()["graylog"]["error"] == "" and "k1" not in json.dumps(again.view())


def test_given_up_after_a_day_and_nothing_kept_when_off(env):
    s, store, eng = env
    gl = Graylog("k1")
    on(s, gl)
    o = Outputs(s, store, retry_s=0.05)
    store.outbox_put("graylog", int(time.time()) - 90000, "{}")
    o._deliver("graylog")
    assert o.state["graylog"]["dropped"] == 1 and not store.outbox_waiting("graylog") and not gl.got
    store.outbox_put("graylog", int(time.time()), "{}")
    s.data["outputs"]["graylog"]["enabled"] = False
    o._deliver("graylog")
    assert not store.outbox_waiting("graylog")


def test_fields_agreed_with_cloudlogs2gelf(env):
    from test_m365 import msg
    from app.ingest import handle_event
    s, store, eng = env
    gl, now = Graylog("k1"), int(time.time())
    on(s, gl)
    eng.outputs = Outputs(s, store, eng.status, retry_s=0.05)
    for i in range(10):
        handle_event(eng, msg(now - 300 + i * 10), now)
    eng.run_rules(now)
    handle_event(eng, msg(now - 100, out="interrupted", code="50074"), now)
    eng.run_rules(now)
    handle_event(eng, msg(now - 50, out="success"), now)
    eng.run_rules(now)
    assert wait(lambda: len(gl.alarms()) == 3)
    a, b, c = gl.alarms()
    assert (a["host"], a["_log_source"], a["_aunox_type"], a["_aunox_event"], a["_aunox_rule"]) == ("aunox", "aunox", "alarm", "opened", "failed_logins")
    assert (a["_tenant"], a["_tenant_id"], a["_user"], a["_src_ip"]) == ("Alfa", "t-1", "ana@example.com", "203.0.113.66")
    assert a["_event_time"] == time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - 210))
    assert "m365:" not in json.dumps(a) and "Microsoft 365 · Alfa" in a["short_message"]
    assert [x["_aunox_level"] for x in (a, b, c)] == [2, 4, 4] and [x["_aunox_event"] for x in (a, b, c)] == ["opened", "raised", "raised"]
    assert a["_aunox_alarm_id"] == b["_aunox_alarm_id"] != c["_aunox_alarm_id"]     # same id and level means the same alarm
    assert wait(lambda: any(m["_aunox_type"] == "status" for m in gl.got))
    st = next(m for m in gl.got if m["_aunox_type"] == "status")
    assert st["_aunox_state"] == "ok" and "_aunox_rule" not in st
    for m in gl.got:
        for k, v in m.items():
            number = k in ("timestamp", "level", "_aunox_level", "_aunox_attempts", "_aunox_open_alarms", "_aunox_last_flow_s", "_aunox_last_log_s", "_aunox_target_count")
            assert type(v) is (int if number else str), k
        n = len(eng.alarms)
        handle_event(eng, m, now)                       # back from Graylog: nothing happens
        assert len(eng.alarms) == n


def test_status_tells_what_is_wrong(env):
    _, _, eng = env
    now = int(time.time())
    eng.started = now - 3600
    eng._rules_ok = now
    assert eng.status() == {"state": "ok", "text": "ok", "open_alarms": 0}              # never had NetFlow or logs: not a fault
    eng.feeds["flows"].hit("vector", now - 700)
    eng.feeds["events"].hit("10.0.0.1", now)
    x = eng.status()
    assert x["state"] == "error" and x["text"] == "error: no NetFlow for 11 min" and x["last_flow_s"] >= 700
    eng._rules_ok = now - 100
    assert "the rules are not running" in eng.status()["text"]


def test_the_pack_brings_the_input_and_its_key():
    from app import packs
    p = packs.alarms_pack("s3cret", 4, 12203)
    assert p["rev"] == 4 and p["parameters"] == [] and [e["type"]["name"] for e in p["entities"]] == ["input"]
    c = p["entities"][0]["data"]["configuration"]
    assert c["authorization_header_name"] == {"@type": "string", "@value": "X-Aunox-Key"}
    assert c["authorization_header_value"] == {"@type": "string", "@value": "s3cret"} and c["port"] == {"@type": "integer", "@value": 12203}
    rule = next(e["data"]["source"]["@value"] for e in packs.events_pack()["entities"] if "route" in e["data"].get("title", {}).get("@value", ""))
    assert 'to_string($message.log_source) != "aunox"' in rule


def test_a_silent_detector_is_a_fault(env):                                          # noqa: F811
    s, _, eng = env
    now = int(time.time())
    eng.started, eng._rules_ok = now - 9 * 3600, now
    assert eng.status()["state"] == "ok"                                              # there never was one
    eng.findings.state["last"] = now - 4 * 3600
    assert eng.status()["text"] == "error: the log anomaly detector is silent for 4 h"
    eng.started = now - 60
    assert eng.status()["state"] == "ok"                                              # just started: it gets its two hours
    eng.started, eng.findings.state["last"] = now - 30 * 86400, now - 8 * 86400
    assert eng.status()["state"] == "ok"
    s.data["detector"]["enabled"] = False
    eng.findings.state["last"] = now - 4 * 3600
    assert eng.status()["state"] == "ok"

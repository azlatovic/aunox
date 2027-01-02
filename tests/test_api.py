import time
from fastapi.testclient import TestClient

from app.api import create_app
from app.config import Settings
from app.engine import Engine
from app.store import Store


class St:
    pass


def make(tmp_path):
    st = St()
    st.settings = Settings(tmp_path / "aunox.yaml")
    st.store = Store(tmp_path / "aunox.db", st.settings["archives"], st.settings.is_internal)
    st.engine = Engine(st.settings, st.store)
    st.vector = None
    return st, TestClient(create_app(st), client=("127.0.0.1", 50000))


def test_setup_login_and_pages(tmp_path):
    st, c = make(tmp_path)
    assert c.get("/", follow_redirects=False).headers["location"] == "/setup"
    assert c.get("/api/graph").status_code == 409
    assert c.post("/api/setup", json={"site": "Test", "password": "short"}).status_code == 400
    r = c.post("/api/setup", json={"site": "Test", "password": "long-enough-pw"})
    assert r.status_code == 200
    assert "admin_password" in (tmp_path / "aunox.yaml").read_text() and "long-enough-pw" not in (tmp_path / "aunox.yaml").read_text()
    assert c.get("/api/graph?window=30").status_code == 200          # session from setup
    assert c.post("/api/setup", json={"password": "another-password"}).status_code == 409
    c.cookies.clear()
    assert c.get("/api/graph").status_code == 401
    assert c.post("/api/login", json={"password": "wrong-password"}).status_code == 401
    assert c.post("/api/login", json={"password": "long-enough-pw"}).status_code == 200
    for path in ("/", "/host/10.0.0.1", "/settings"):
        r = c.get(path)
        assert r.status_code == 200 and "Content-Security-Policy" in r.headers
    assert c.get("/host/not-an-ip").status_code == 400
    assert c.get("/api/graph?window=7").status_code == 400


def test_vector_ingest_needs_token(tmp_path):
    st, c = make(tmp_path)
    c.post("/api/setup", json={"password": "long-enough-pw"})
    batch = [{"src": "10.1.1.5", "dst": "10.1.1.9", "port": 443, "proto": "TCP", "bytes": 5000, "flows": 4},
             {"src": "8.8.8.8", "dst": "1.1.1.1", "port": 53, "proto": "UDP", "bytes": 100, "flows": 1}]
    assert c.post("/ingest/flows", json=batch).status_code == 403
    r = c.post("/ingest/flows", json=batch, headers={"X-Aunox-Token": st.settings.ingest_token})
    assert r.json()["accepted"] == 4                                   # the Internet-only flow is dropped
    g = c.get("/api/graph?window=30").json()
    assert {n["ip"] for n in g["nodes"]} == {"10.1.1.5", "10.1.1.9"}


def test_content_pack_download(tmp_path):
    st, c = make(tmp_path)
    c.post("/api/setup", json={"password": "long-enough-pw"})
    r = c.get("/api/contentpack/events?host=10.9.9.9")
    assert r.status_code == 200 and "attachment" in r.headers["content-disposition"]
    p = r.json()
    assert p["parameters"][0]["default_value"] == "10.9.9.9" and p["parameters"][1]["default_value"] == 12201


def test_host_actions(tmp_path):
    st, c = make(tmp_path)
    c.post("/api/setup", json={"password": "long-enough-pw"})
    r = c.post("/api/hosts/10.1.1.30", json={"role": "monitoring", "name": "zabbix"}).json()
    assert r["role"] == "monitoring" and r["name"] == "zabbix"
    assert c.post("/api/hosts/10.1.1.30", json={"role": "boss"}).status_code == 400
    r = c.post("/api/hosts/10.1.1.30", json={"ignore": True}).json()
    assert r["ignored"] and r["role"] == "monitoring"
    sett = c.get("/api/settings").json()
    assert sett["roles"] == {"10.1.1.30": "monitoring"} and sett["ignore_hosts"] == ["10.1.1.30"]
    r = c.post("/api/hosts/10.1.1.30", json={"role": "", "name": "", "ignore": False}).json()
    assert r == {"ok": True, "ip": "10.1.1.30", "name": "", "role": "", "ignored": False, "dismissed": 0, "normal": 0}
    assert c.get("/api/graph?window=30&inet=net16").status_code == 200
    assert c.get("/api/graph?window=30&inet=all").status_code == 400


def test_mail_alerts_as_a_content_pack(tmp_path):
    st, c = make(tmp_path)
    st.engine.outputs = None
    c.post("/api/setup", json={"password": "long-enough-pw"})
    assert c.get("/api/contentpack/mail").status_code == 400                       # nobody would get it
    g = {"enabled": True, "host": "10.20.1.8", "port": 12203, "protocol": "http", "min_level": 2}
    assert c.post("/api/settings/outputs", json={"graylog": {**g, "mail_to": "not an address"}}).status_code == 400
    assert c.post("/api/settings/outputs", json={"graylog": {**g, "mail_to": "a@example.com; b@example.com"}}).status_code == 200
    p = c.get("/api/contentpack/mail").json()
    note, alerts = p["entities"][0], p["entities"][1:]
    assert note["data"]["config"]["email_recipients"] == ["a@example.com", "b@example.com"]
    assert len(alerts) == 5 and all(x["data"]["notifications"][0]["notification_id"]["@value"] == note["id"] for x in alerts)
    assert st.settings["outputs"]["graylog"]["key"] not in str(p)
    c.post("/api/settings/outputs", json={"graylog": g})                           # an older page does not wipe the recipients
    assert c.get("/api/contentpack/mail").json()["rev"] == p["rev"]
    c.post("/api/settings/outputs", json={"graylog": {**g, "mail_to": "c@example.com"}})
    assert c.get("/api/contentpack/mail").json()["rev"] == p["rev"] + 1             # Graylog refuses a second pack with the same number


def test_everything_unusual_becomes_normal_but_not_what_came_later(tmp_path):
    st, c = make(tmp_path)
    c.post("/api/setup", json={"password": "long-enough-pw"})
    bl, now, day = st.engine.baseline, int(time.time()), 86400
    bl.since = now - 30 * day
    row = lambda first: [first, now, 1, now // day, 5, 0]
    bl.rows = {("10.1.1.5", "10.1.1.6", 22): row(now - 600), ("10.1.2.5", "INTERNET", 443): row(now - 300),
               ("10.1.1.7", "10.1.1.6", 3389): row(now - 5), ("10.1.1.8", "10.1.1.6", 80): row(now - 29 * day)}
    assert bl.status(now)["new"] == 3
    assert c.post("/api/normal", json={"until": "x"}).status_code == 400
    assert c.post("/api/normal", json={"until": now - 60, "hosts": ["10.1.1.5"]}).json() == {"ok": True, "normal": 2, "dismissed": 0}
    assert bl.status(now)["new"] == 1 and bl.is_new(("10.1.1.7", "10.1.1.6", 3389), now)
    saved = bl.db.execute("SELECT count(*) FROM baseline").fetchone()[0]
    assert saved == 2


def test_one_pack_for_the_graylog_with_the_logs(tmp_path):
    st, c = make(tmp_path)
    st.engine.outputs = None
    c.post("/api/setup", json={"password": "long-enough-pw"})
    get = lambda: c.get("/api/contentpack/logs?host=10.20.1.5").json()
    kinds = lambda p: [e["type"]["name"] for e in p["entities"]]
    assert c.get("/api/contentpack/logs").status_code == 400                        # which Graylog?
    g = {"enabled": True, "host": "10.20.1.8", "port": 12203, "protocol": "http", "min_level": 2}
    c.post("/api/settings/outputs", json={"graylog": g})
    p = get()
    assert p["rev"] == 1 and {x["name"]: x["default_value"] for x in p["parameters"]} == {"AUNOX_HOST": "10.20.1.5", "AUNOX_PORT": 12201}
    assert kinds(p).count("input") == kinds(p).count("stream") == kinds(p).count("output") == 1 and "notification" not in kinds(p)
    c.post("/api/settings/outputs", json={"graylog": {**g, "min_level": 3}})
    assert get() == p                                                               # nothing in it has changed
    c.post("/api/settings/outputs", json={"graylog": {**g, "mail_to": "a@example.com"}})
    q = get()
    assert q["rev"] == 2 and q["id"] == p["id"] and kinds(q).count("event_definition") == 5 and kinds(q).count("notification") == 1
    ids = [e["id"] for e in q["entities"]]
    assert len(ids) == len(set(ids))
    c.post("/api/settings/outputs/graylog/key")
    assert get()["rev"] == 3


def test_learned_traffic_can_be_marked(tmp_path):
    st, c = make(tmp_path)
    st.engine.outputs = None
    c.post("/api/setup", json={"password": "long-enough-pw"})
    st.engine.baseline.learn(1_700_000_000, {("10.20.2.5", "10.20.1.4", 445, "TCP"): [2, 900]}, {})
    k = {"src": "10.20.2.5", "dst": "10.20.1.4", "port": 445}
    assert c.post("/api/learned", json={**k, "normal": False}).status_code == 200
    r = c.get("/api/learned/10.20.1.4").json()
    assert r["total"] == 1 and r["rows"][0]["new"] and r["rows"][0]["marked"] == 2
    assert c.post("/api/learned", json={**k, "port": 1}).status_code == 404 and c.post("/api/learned", json={"src": "x"}).status_code == 400


def test_addresses_of_the_scheme(tmp_path):
    st, c = make(tmp_path)
    st.engine.outputs = None
    c.post("/api/setup", json={"password": "long-enough-pw"})
    post = lambda **k: c.post("/api/settings/links", json=k).status_code
    ok = {"aunox": "10.20.1.5", "netflow": "graylog.example.com", "cloudlogs": "https://10.20.1.9:8443"}
    assert post(**ok) == 200 and c.get("/api/settings").json()["links"] == ok
    assert Settings(tmp_path / "aunox.yaml")["links"] == ok
    for bad in ({"netflow": "http://10.20.1.8"}, {"aunox": "a b"}, {"cloudlogs": "javascript:alert(1)"}, {"cloudlogs": "https://x/<b>"}):
        assert post(**bad) == 400
    assert post(**{**ok, "cloudlogs": ""}) == 200


def test_the_key_for_alarms_stays_secret(tmp_path):
    st, c = make(tmp_path)
    st.engine.outputs = None
    assert c.get("/api/contentpack/alarms").status_code in (401, 403, 409)          # not without a login
    c.post("/api/setup", json={"password": "long-enough-pw"})
    r = c.post("/api/settings/outputs", json={"graylog": {"enabled": True, "host": "10.20.1.8", "port": 12203, "protocol": "http", "min_level": 2}})
    assert r.status_code == 200
    g = Settings(tmp_path / "aunox.yaml")["outputs"]["graylog"]
    assert len(g["key"]) == 64 and g["key_rev"] == 1
    page = c.get("/api/settings")
    assert g["key"] not in page.text and page.json()["outputs"]["graylog"]["protocol"] == "http"
    p = c.get("/api/contentpack/alarms")
    conf = p.json()["entities"][0]["data"]["configuration"]
    assert conf["authorization_header_value"]["@value"] == g["key"] and p.headers["cache-control"] == "no-store" and p.json()["rev"] == 1
    c.post("/api/settings/outputs", json={"graylog": {"enabled": True, "host": "10.20.1.9", "port": 12203, "protocol": "http", "min_level": 2}})
    assert c.get("/api/contentpack/alarms").json()["entities"][0]["data"]["configuration"]["authorization_header_value"]["@value"] == g["key"]
    c.post("/api/settings/outputs/graylog/key")
    q = c.get("/api/contentpack/alarms").json()
    assert q["rev"] == 2 and q["id"] == p.json()["id"] and g["key"] not in str(q)


def test_change_password_in_the_page_and_on_the_command_line(tmp_path, monkeypatch):
    from app import main as cli
    from app.config import Settings
    st, c = make(tmp_path)
    c.post("/api/setup", json={"site": "Test", "password": "long-enough-pw"})
    other = type(c)(c.app, client=("127.0.0.1", 50001))
    assert other.post("/api/password", json={"current": "long-enough-pw", "password": "second-password"}).status_code == 401
    assert other.post("/api/login", json={"password": "long-enough-pw"}).status_code == 200
    assert c.post("/api/password", json={"current": "wrong", "password": "second-password"}).status_code == 400
    assert c.post("/api/password", json={"current": "long-enough-pw", "password": "short"}).status_code == 400
    assert other.get("/api/settings").status_code == 200
    assert c.post("/api/password", json={"current": "long-enough-pw", "password": "second-password"}).status_code == 200
    assert c.get("/api/settings").status_code == 200 and other.get("/api/settings").status_code == 401      # the others are out
    assert other.post("/api/login", json={"password": "long-enough-pw"}).status_code == 401

    # the command line, while the server runs and later saves its settings
    monkeypatch.setattr(cli, "CONFIG_FILE", st.settings.path)
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt: "third-password")
    cli.main(["set-password"])
    assert c.get("/api/settings").status_code == 401
    st.settings.save()
    assert c.post("/api/login", json={"password": "second-password"}).status_code == 401
    assert c.post("/api/login", json={"password": "third-password"}).status_code == 200
    assert not st.settings.path.with_name("new-password").exists() and Settings(st.settings.path)["site"]["name"] == "Test"
    cli.main(["reset-password"])
    assert c.get("/api/settings").status_code == 409


def test_update_from_the_page(tmp_path, monkeypatch):
    import json as js
    from app import update
    st, c = make(tmp_path)
    assert c.get("/api/update").status_code == 409                       # nothing before the setup
    c.post("/api/setup", json={"password": "long-enough-pw"})
    u = c.app.state.updates
    u.request, u.status = tmp_path / "request" / "update", tmp_path / "status"
    asked = []
    files = {"app/__init__.py": '__version__ = "99.1.0"\n', "CHANGELOG.md": "# Changelog\n\n## 99.1.0 - x\n- new\n\n## 99.0.0 - x\n- newer\n\n## 0.1.0 - x\n- old\n"}
    monkeypatch.setattr(update, "_get", lambda name: asked.append(name) or files[name])
    c.post("/api/settings/updates", json={"check": False})
    assert c.get("/api/update").json()["latest"] == "" and not asked      # switched off: GitHub is not asked
    c.post("/api/settings/updates", json={"check": True})
    v = c.get("/api/update").json()
    assert v["newer"] and "- newer" in v["notes"] and "- old" not in v["notes"] and not v["possible"]
    assert c.post("/api/update", json={}).status_code == 409              # no service on the server
    for d in ("request", "status"):
        (tmp_path / d).mkdir()
    (tmp_path / "status" / "ready").touch()
    assert c.post("/api/update", json={}).status_code == 200 and u.request.exists() and u.request.stat().st_size == 0
    assert c.get("/api/update").json()["state"] == "asked" and c.post("/api/update", json={}).status_code == 409
    u.request.unlink()
    (tmp_path / "status" / "state.json").write_text(js.dumps({"state": "failed", "at": int(time.time()), "message": "no room"}))
    v = c.get("/api/update").json()
    assert (v["state"], v["message"]) == ("failed", "no room")
    u._next, files["app/__init__.py"] = 0, '__version__ = "1.0; rm"\n'
    assert "GitHub" in c.get("/api/update").json()["error"]
    other = type(c)(c.app, client=("127.0.0.1", 50002))
    assert other.post("/api/update", json={}).status_code == 401


def test_an_update_brings_its_own_scripts(tmp_path):
    from app import __version__
    st, c = make(tmp_path)
    html = c.get("/setup").text
    assert f'src="/static/setup.js?v={__version__}"' in html and '.js"' not in html and '.css"' not in html
    for path in (f"/static/setup.js?v={__version__}", "/i18n/en.json"):
        r = c.get(path)
        assert r.status_code == 200 and r.headers["cache-control"] == "no-cache" and r.headers.get("etag")


def test_scripts_have_no_syntax_errors():
    import shutil
    import subprocess
    from app.api import UI
    node = shutil.which("node")
    for f in (UI / "static").glob("*.js") if node else ():
        r = subprocess.run([node, "--check", str(f)], capture_output=True, text=True)
        assert r.returncode == 0, r.stderr

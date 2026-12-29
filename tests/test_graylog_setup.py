"""The installer's step that connects a new Graylog with aunox, against a small stand-in for Graylog."""

import importlib.util
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from app import packs
from app.config import Settings

STEP = Path(__file__).resolve().parent.parent / "deploy" / "graylog_setup.py"


@pytest.fixture
def graylog(monkeypatch, tmp_path):
    g = {"packs": {}, "installed": {}, "resumed": [], "index_set": None, "refuse": None, "notes": [], "mails": [], "mail_ok": True,
         "streams": [{"id": "s0", "title": "Default Stream", "disabled": False}]}

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def answer(self, body, code=200):
            raw = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def handle_any(self):
            n = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(n)) if n else None
            parts = self.path.split("?")[0].strip("/").split("/")[1:]
            assert self.headers["X-Requested-By"] and self.headers["Authorization"].startswith("Basic ")
            if parts == ["system"]:
                return self.answer({"version": "7.2.3"})
            if parts[:2] == ["system", "content_packs"]:
                if len(parts) == 2:
                    if body["id"] in g["packs"]:
                        return self.answer({"message": "Content pack already exists."}, 400)
                    g["packs"][body["id"]] = body
                    return self.answer({}, 201)
                if parts[3:] == ["installations"]:
                    return self.answer({"total": 0, "installations": g["installed"].get(parts[2], [])})
                pack = g["packs"][parts[2]]
                if g["refuse"] == pack["name"]:
                    return self.answer({"message": "bad pack"}, 500)
                assert int(parts[3]) == pack["rev"]
                want = {p["name"]: p["type"] for p in pack["parameters"]}
                assert {k: v["@type"] for k, v in body["entity"]["parameters"].items()} == want
                g["installed"][parts[2]] = [body["entity"]["parameters"]]
                g["streams"] += [{"id": e["id"], "title": e["data"]["title"]["@value"], "disabled": True}
                                 for e in pack["entities"] if e["type"]["name"] == "stream"]
                g["notes"] += [{"id": "n1", "title": e["data"]["title"]["@value"], "config": dict(e["data"]["config"])}
                               for e in pack["entities"] if e["type"]["name"] == "notification"]
                return self.answer({})
            if parts[:2] == ["events", "notifications"]:
                if self.command == "GET":
                    return self.answer({"notifications": g["notes"]})
                if self.command == "PUT":
                    g["notes"] = [body if n["id"] == parts[2] else n for n in g["notes"]]
                    return self.answer(body)
                if not g["mail_ok"]:
                    return self.answer({"message": "Couldn't connect to host"}, 500)
                g["mails"].append(next(n for n in g["notes"] if n["id"] == parts[2])["config"]["email_recipients"])
                return self.answer({})
            if parts == ["streams"]:
                return self.answer({"total": 1, "streams": g["streams"]})
            if parts[-1] == "resume":
                s = next(s for s in g["streams"] if s["id"] == parts[1])
                s["disabled"] = False
                g["resumed"].append(s["title"])
                return self.answer({})
            if self.command == "PUT":
                g["index_set"] = body
                return self.answer(body)
            return self.answer({"index_sets": [{"id": "x", "default": False}, {"id": "i1", "default": True, "shards": 1, "data_tiering": {"type": "hot_only"}}]})

        do_GET = do_POST = do_PUT = handle_any

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    monkeypatch.setenv("GRAYLOG_URL", f"http://127.0.0.1:{srv.server_port}/api")
    monkeypatch.setenv("GRAYLOG_PASSWORD", "x")
    monkeypatch.setenv("LOG_GB", "40")
    spec = importlib.util.spec_from_file_location("graylog_setup", STEP)
    g["step"] = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(g["step"])
    monkeypatch.setattr(g["step"], "CONFIG_FILE", tmp_path / "aunox.yaml")
    g["config"] = tmp_path / "aunox.yaml"
    yield g
    srv.shutdown()


def names(g):
    return {g["packs"][i]["name"].split()[-1] for i in g["installed"]}


def test_a_new_graylog_is_connected_once(graylog):
    graylog["step"].main()
    assert names(graylog) == {"inputs", "flows", "events", "alarms"}
    assert graylog["resumed"] == ["aunox flows", "aunox events"]
    given = graylog["installed"][packs.flows_pack()["id"]][0]
    assert given["AUNOX_HOST"]["@value"] == "198.18.200.10" and given["AUNOX_PORT"]["@value"] == 12202
    s = graylog["index_set"]
    assert s["use_legacy_rotation"] and s["data_tiering"] is None and s["shards"] == 1
    assert s["rotation_strategy"]["max_size"] * s["retention_strategy"]["max_number_of_indices"] == 40 * 1024 ** 3
    out = Settings(graylog["config"])["outputs"]["graylog"]
    assert out["enabled"] and out["host"] == "graylog" and len(out["key"]) == 64
    assert not Settings(graylog["config"]).configured             # the admin still sets the password
    graylog["step"].main()                                       # again: nothing new
    assert len(graylog["resumed"]) == 2 and Settings(graylog["config"])["outputs"]["graylog"]["key"] == out["key"]


def test_it_goes_on_where_it_stopped(graylog):
    graylog["refuse"] = "Aurum NOX events"
    with pytest.raises(graylog["step"].Refused):
        graylog["step"].main()
    assert names(graylog) == {"inputs", "flows"}
    graylog["refuse"] = None
    graylog["step"].main()
    assert names(graylog) == {"inputs", "flows", "events", "alarms"} and graylog["resumed"] == ["aunox flows", "aunox events"]


def test_alarms_continue_too(graylog):
    graylog["refuse"] = "Aurum NOX alarms"
    with pytest.raises(graylog["step"].Refused):
        graylog["step"].main()
    graylog["refuse"] = None
    graylog["step"].main()
    assert "alarms" in names(graylog)


def test_mail_is_set_up_tested_and_changed(graylog, monkeypatch):
    graylog["step"].main()
    monkeypatch.setenv("MAIL_TO", "a@example.com,b@example.com")
    monkeypatch.setenv("AUNOX_URL", "http://10.1.1.5:8090")
    graylog["step"].main()
    assert "mail" in names(graylog) and graylog["mails"] == [["a@example.com", "b@example.com"]]
    out = Settings(graylog["config"])["outputs"]["graylog"]
    assert out["mail_to"] == ["a@example.com", "b@example.com"] and out["url"] == "http://10.1.1.5:8090" and out["key"]
    monkeypatch.setenv("MAIL_TO", "c@example.com")
    graylog["step"].main()                                       # the pack stays, the recipient changes
    assert graylog["mails"][-1] == ["c@example.com"] and len(graylog["notes"]) == 1
    graylog["mail_ok"] = False
    with pytest.raises(SystemExit, match="could not send"):
        graylog["step"].main()

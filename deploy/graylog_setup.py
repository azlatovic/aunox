"""Connect a new Graylog, made by install.sh --with-graylog, with the aunox beside it: content packs, streams, disk limit.

Runs during the installation, until it has succeeded once, inside a short-lived aunox container. It does what an administrator would click in
Graylog; aunox itself never talks to the Graylog API and keeps no password. Safe to run again: what is there is left alone.
With MAIL_TO it only sets up the mail alerts; deploy/mail.sh runs it that way.
Environment: GRAYLOG_PASSWORD, LOG_GB (disk for logs), MAIL_TO (recipients, with commas), AUNOX_URL (page of aunox).
"""

import base64
import json
import os
import sys
import time
import urllib.error
import urllib.request

sys.path.insert(0, "/opt/aunox")
from app import packs                                      # noqa: E402
from app.config import CONFIG_FILE, Settings               # noqa: E402

URL = os.environ.get("GRAYLOG_URL", "http://graylog:9000/api")
AUNOX = os.environ.get("AUNOX_HOST", "198.18.200.10")
INDICES = 20
ROTATION = "org.graylog2.indexer.rotation.strategies.SizeBasedRotationStrategy"
RETENTION = "org.graylog2.indexer.retention.strategies.DeletionRetentionStrategy"
_open = urllib.request.build_opener(urllib.request.ProxyHandler({})).open


class Refused(Exception):
    pass


def call(method: str, path: str, body=None):
    auth = base64.b64encode(f"admin:{os.environ['GRAYLOG_PASSWORD']}".encode()).decode()
    rq = urllib.request.Request(URL + path, method=method, data=None if body is None else json.dumps(body).encode(), headers={
        "Authorization": "Basic " + auth, "Accept": "application/json", "Content-Type": "application/json", "X-Requested-By": "aunox-install"})
    try:
        with _open(rq, timeout=60) as r:
            raw = r.read()
    except urllib.error.HTTPError as e:
        raise Refused(f"{method} {path}: HTTP {e.code} {e.read(300).decode(errors='replace')}") from None
    return json.loads(raw) if raw else None


def wait(seconds: int = 180) -> None:
    end = time.monotonic() + seconds
    while True:
        try:
            call("GET", "/system")
            return
        except (OSError, Refused) as e:
            if time.monotonic() > end:
                raise SystemExit(f"  ERROR: Graylog does not answer: {e}")
            time.sleep(3)


def install(pack: dict) -> bool:
    """True if the pack was installed now, False if this Graylog has it already."""
    path = f"/system/content_packs/{pack['id']}"
    if call("GET", path + "/installations")["installations"]:
        return False
    try:
        call("POST", "/system/content_packs", pack)
    except Refused as e:
        if "already exists" not in str(e):
            raise
    given = {p["name"]: {"@type": p["type"], "@value": p["default_value"]} for p in pack["parameters"]}
    call("POST", f"{path}/{pack['rev']}/installations", {"entity": {"parameters": given, "comment": "aunox installer"}})
    return True


def start_stream(title: str) -> None:
    for s in call("GET", "/streams")["streams"]:
        if s["title"] == title and s["disabled"]:
            call("POST", f"/streams/{s['id']}/resume")


def limit_disk(gb: int) -> None:
    """The oldest logs go when this much is used. Graylog's own default counts days only and can fill the disk."""
    sets = call("GET", "/system/indices/index_sets?skip=0&limit=0&stats=false")["index_sets"]
    s = next(x for x in sets if x.get("default"))
    s.update(use_legacy_rotation=True, data_tiering=None,
             rotation_strategy_class=ROTATION, rotation_strategy={"type": ROTATION + "Config", "max_size": max(1, gb) * 1024 ** 3 // INDICES},
             retention_strategy_class=RETENTION, retention_strategy={"type": RETENTION + "Config", "max_number_of_indices": INDICES})
    call("PUT", f"/system/indices/index_sets/{s['id']}", s)


def mail(to: list[str]) -> None:
    """Alerts and mail notification; a second run changes the recipients. Then a test mail."""
    s = Settings(CONFIG_FILE)
    g = s.data["outputs"]["graylog"]
    if to != g.get("mail_to"):
        g.update(mail_to=to, mail_rev=int(g.get("mail_rev") or 0) + 1)
    if not g.get("url"):
        g["url"] = os.environ.get("AUNOX_URL", "")
    s.save()
    pack = packs.mail_pack(to, int(g["mail_rev"]))
    new, title = install(pack), pack["entities"][0]["data"]["title"]["@value"]
    note = next((n for n in call("GET", "/events/notifications?per_page=200")["notifications"] if n["title"] == title), None)
    if not note:
        raise SystemExit(f"  ERROR: Graylog has no notification \"{title}\". Uninstall the pack \"{pack['name']}\" there and run this again")
    if not new and note["config"]["email_recipients"] != to:
        note["config"]["email_recipients"] = to
        call("PUT", f"/events/notifications/{note['id']}", note)
    print("  OK: mail alerts are set up in Graylog")
    try:
        call("POST", f"/events/notifications/{note['id']}/test")
        print(f"  OK: Graylog sent a test mail to {', '.join(to)}")
    except Refused as e:
        raise SystemExit(f"  ERROR: Graylog could not send the test mail: {e}")


def main() -> None:
    wait()
    to = [x for x in os.environ.get("MAIL_TO", "").replace(",", " ").split() if x]
    if to:
        mail(to)
        return
    new = install(packs.inputs_pack())
    if new:
        print("  OK: Graylog listens for syslog, NetFlow and Beats")
        try:
            limit_disk(int(os.environ.get("LOG_GB", "20")))
            print(f"  OK: logs may use about {os.environ.get('LOG_GB', '20')} GB, then the oldest are deleted")
        except (Refused, KeyError, StopIteration) as e:
            print(f"  WARNING: no disk limit set, do it in Graylog under System > Indices ({e})")
    for role, pack in (("flows", packs.flows_pack(AUNOX)), ("events", packs.events_pack(AUNOX))):
        install(pack)
        start_stream(f"aunox {role}")             # Graylog creates streams stopped
        print(f"  OK: Graylog sends {role} to aunox")
    s = Settings(CONFIG_FILE)
    g = s.data["outputs"]["graylog"]
    if g["host"] in ("", "graylog"):              # not one the administrator has set to somewhere else
        g.update(enabled=True, host="graylog", port=12203, protocol="http")
        if not g["key"]:
            g["key"], g["key_rev"] = packs.new_key(), 1
        s.save()
        install(packs.alarms_pack(g["key"], int(g["key_rev"]), 12203))
        print("  OK: aunox sends its alarms to Graylog")


if __name__ == "__main__":
    try:
        main()
    except Refused as e:
        raise SystemExit(f"  ERROR: Graylog refused: {e}")

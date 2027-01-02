"""Graylog content packs for the two roles, built from the rule files.

Flows pack:  stream "aunox flows" (messages that have nf_src_address)
             + GELF UDP output to aunox (flows port)
Events pack: pipeline rules that set graph_* fields (logins, DHCP),
             pipeline on the existing Default Stream, which routes those
             messages to stream "aunox events" + GELF UDP output to aunox (events port)

The container's address and port are pack parameters; the download from the
setup page fills them in as defaults, the admin can still change them in
Graylog's install dialog. The settings page offers two: flows, for the Graylog that receives NetFlow, and logs, for the one
with the logs, which also takes the alarms and sends the mail: events + alarms (an input with a key) + mail in one.
The installer and mail.sh put the three parts into the Graylog they made one by one.
"""

from __future__ import annotations

import secrets
import uuid
from pathlib import Path

from . import __version__

SIDECAR_DIR = Path(__file__).resolve().parent.parent / "graylog" / "sidecar"
RULES_DIR = Path(__file__).resolve().parent.parent / "graylog" / "rules"
CONSTRAINTS = [{"type": "server-version", "version": ">=6.0.0"}]
KEY_HEADER = "X-Aunox-Key"
NS = uuid.UUID("6b1d6f0e-6e0c-4f43-9d55-61756e6f7801")   # fixed namespace: same ids on every build


def _id(name: str) -> str:
    return str(uuid.uuid5(NS, name))


def _s(v: str) -> dict:
    return {"@type": "string", "@value": v}


def _b(v: bool) -> dict:
    return {"@type": "boolean", "@value": v}


def _i(v: int) -> dict:
    return {"@type": "integer", "@value": v}


def _p(name: str) -> dict:
    return {"@type": "parameter", "@value": name}


def _entity(kind: str, eid: str, data: dict) -> dict:
    return {"v": "1", "type": {"name": kind, "version": "1"}, "id": eid, "data": data, "constraints": CONSTRAINTS}


def _output(role: str) -> dict:
    return _entity("output", _id(f"output-{role}"), {
        "title": _s(f"aunox {role}"),
        "type": _s("org.graylog2.outputs.GelfOutput"),
        "configuration": {
            "hostname": _p("AUNOX_HOST"),
            "port": _p("AUNOX_PORT"),
            "protocol": _s("UDP"),
            "connect_timeout": _i(1000),
            "reconnect_delay": _i(500),
            "queue_size": _i(512),
            "max_inflight_sends": _i(512),
            "tcp_no_delay": _b(False),
            "tcp_keep_alive": _b(False),
            "tls_verification_enabled": _b(False),
            "tls_trust_cert_chain": _s(""),
        },
    })


def _stream(role: str, rules: list[dict], description: str) -> dict:
    return _entity("stream", _id(f"stream-{role}"), {
        "alarm_callbacks": [],
        "outputs": [_s(_id(f"output-{role}"))],
        "remove_matches": _b(False),          # messages stay in the Default Stream
        "title": _s(f"aunox {role}"),
        "stream_rules": rules,
        "alert_conditions": [],
        "matching_type": _s("AND"),
        "disabled": _b(False),
        "description": _s(description),
        "default_stream": _b(False),
    })


def _params(host: str, port: int) -> list[dict]:
    return [
        {"name": "AUNOX_HOST", "title": "Aurum NOX address", "description": "IP or host name of the aunox container, as Graylog reaches it",
         "type": "string", "default_value": host},
        {"name": "AUNOX_PORT", "title": "Aurum NOX UDP port", "description": "aunox port for this role (flows 12202, events 12201 by default)",
         "type": "integer", "default_value": port},
    ]


def _pack(role: str, summary: str, description: str, entities: list[dict], host: str, port: int, rev: int = 1) -> dict:
    return {"v": "1", "id": _id(f"pack-{role}"), "rev": rev, "name": f"Aurum NOX {role}",
            "summary": summary, "description": description, "vendor": "Aurum NOX (aunox)",
            "url": "https://github.com/azlatovic/aunox", "parameters": _params(host, port), "entities": entities}


def flows_pack(host: str = "127.0.0.1", port: int = 12202) -> dict:
    rule = {"type": _s("PRESENCE"), "field": _s("nf_src_address"), "value": _s(""),
            "inverted": _b(False), "description": _s("NetFlow records")}
    return _pack("flows", f"NetFlow records to Aurum NOX (v{__version__})",
                 "Sends every NetFlow record over GELF UDP to Aurum NOX. Install on the Graylog that receives NetFlow. "
                 "Nothing is changed in existing streams; uninstall removes the stream and the output.",
                 [_output("flows"), _stream("flows", [rule], "NetFlow records for Aurum NOX")], host, port)


def _rule_files() -> list[tuple[int, str, str]]:
    out = []
    for f in sorted(RULES_DIR.glob("s*-*.rule")):
        stage = int(f.name[1])
        src = f.read_text().strip()
        title = src.split('"')[1]
        out.append((stage, title, src))
    return out


def events_pack(host: str = "127.0.0.1", port: int = 12201) -> dict:
    rules = _rule_files()
    entities = [_entity("pipeline_rule", _id("rule-" + title), {"title": _s(title), "description": _s("Aurum NOX"), "source": _s(src)})
                for _, title, src in rules]
    stages = sorted({s for s, _, _ in rules})
    dsl = 'pipeline "aunox events"\n'
    for st in stages:
        # "match pass": every stage runs even when none of the rules before it applied, because the last
        # stage sends every log, also those that are neither a login nor a lease
        dsl += f"stage {st} match pass\n" + "".join(f'rule "{t}"\n' for s, t, _ in rules if s == st)
    dsl += "end"
    default_stream = _id("stream-title-default")
    entities.append(_entity("stream_title", default_stream, {"title": _s("Default Stream")}))
    entities.append(_entity("pipeline", _id("pipeline-events"), {
        "title": _s("aunox events"), "description": _s("Logins and DHCP leases for Aurum NOX"),
        "source": _s(dsl), "connected_streams": [_s(default_stream)]}))
    entities.append(_output("events"))
    entities.append(_stream("events", [], "Every log once for Aurum NOX (filled by pipeline aunox events)"))
    return _pack("events", f"Logs to Aurum NOX: logins, DHCP, anomaly detector (v{__version__})",
                 "Pipeline rules set graph_* fields on SSH, Proxmox, MikroTik, web logins and MikroTik DHCP leases, "
                 "route every log except NetFlow to stream \"aunox events\" and send it over GELF UDP to Aurum NOX, "
                 "which passes the logs on to the anomaly detector if there is one. "
                 "Install on every Graylog that holds such logs. Messages stay in the Default Stream.",
                 entities, host, port, rev=4)


def _input(title: str, kind: str, port: int, more: dict) -> dict:
    return _entity("input", _id("input-" + title), {
        "title": _s(title), "type": _s(kind), "global": _b(False), "static_fields": {}, "extractors": [],
        "configuration": {"bind_address": _s("0.0.0.0"), "port": _i(port), "recv_buffer_size": _i(4194304),
                          "number_worker_threads": _i(2), "charset_name": _s("UTF-8"), **more}})


def inputs_pack() -> dict:
    """For a new Graylog that receives nothing yet: syslog, NetFlow and Beats (Windows). Used by install.sh --with-graylog."""
    tcp = {"tls_enable": _b(False), "tls_cert_file": _s(""), "tls_key_file": _s(""), "tls_key_password": _s(""),
           "tls_client_auth": _s("disabled"), "tls_client_auth_cert_file": _s(""), "tcp_keepalive": _b(False)}
    syslog = {"force_rdns": _b(False), "allow_override_date": _b(True), "store_full_message": _b(False),
              "expand_structured_data": _b(False)}
    pack = _pack("inputs", f"Inputs for a new Graylog (v{__version__})", "Syslog on 1514 (UDP and TCP), NetFlow on 2055, Beats on 5044.", [
        _input("Syslog UDP", "org.graylog2.inputs.syslog.udp.SyslogUDPInput", 1514, syslog),
        _input("Syslog TCP", "org.graylog2.inputs.syslog.tcp.SyslogTCPInput", 1514,
               {**syslog, **tcp, "use_null_delimiter": _b(False), "max_message_size": _i(2097152)}),
        _input("NetFlow", "org.graylog.plugins.netflow.inputs.NetFlowUdpInput", 2055, {}),
        _input("Beats", "org.graylog.plugins.beats.Beats2Input", 5044, {**tcp, "no_beats_prefix": _b(False)}),
    ], "", 0)
    pack["parameters"] = []
    return pack


def new_key() -> str:
    return secrets.token_hex(32)


def alarms_pack(key: str, rev: int = 1, port: int = 12203) -> dict:
    """The input that receives the alarms of aunox: GELF HTTP that asks for a key. The pack is a secret, because the key
    is readable in it; Graylog encrypts it when the input is created. Never part of the repository."""
    if not key:
        raise ValueError("no key")
    pack = _pack("alarms", f"Input for the alarms of Aurum NOX (v{__version__})",
                 "A GELF HTTP input that accepts only messages with the key of this aunox. No streams, no alerts. "
                 "Contains the key: delete the file after installing it.",
                 [_entity("input", _id("input-alarms"), {
                     "title": _s("aunox alarms"),
                     "type": _s("org.graylog2.inputs.gelf.http.GELFHttpInput"),
                     "global": _b(False),
                     "static_fields": {},
                     "extractors": [],
                     "configuration": {
                         "bind_address": _s("0.0.0.0"), "port": _i(port), "recv_buffer_size": _i(1048576), "number_worker_threads": _i(2),
                         "tls_enable": _b(False), "tls_cert_file": _s(""), "tls_key_file": _s(""), "tls_key_password": _s(""),
                         "tls_client_auth": _s("disabled"), "tls_client_auth_cert_file": _s(""), "tcp_keepalive": _b(False),
                         "enable_bulk_receiving": _b(False), "enable_cors": _b(False), "max_chunk_size": _i(65536), "idle_writer_timeout": _i(60),
                         "decompress_size_limit": _i(8388608), "charset_name": _s("UTF-8"),
                         "authorization_header_name": _s(KEY_HEADER), "authorization_header_value": _s(key)},
                 })], "", 0, rev=rev)
    pack["parameters"] = []
    return pack


MAIL_REV = 1                 # raise it when the alerts below change
MAIL_BODY = """${event_definition_title}
${event_definition_description}
${if event.fields.what}
What:   ${event.fields.what}${end}${if event.fields.target}
Target: ${event.fields.target}${end}${if event.fields.when}
When:   ${event.fields.when} (UTC)${end}${if event.fields.link}
aunox:  ${event.fields.link}${end}

Alert time: ${event.timestamp}
${if backlog}
Messages:
${foreach backlog message}- ${message.message}
${end}${end}
--
Sent by Graylog for Aurum NOX
"""


def mail_pack(to: list[str], rev: int = 0) -> dict:
    """Alerts on what aunox reports, and the one mail notification they all use. Holds no key."""
    if not to:
        raise ValueError("no recipient")
    mail = _id("notification-mail")
    fields = {"site": "${source.aunox_site}", "target": "${source.aunox_targets}", "when": "${source.event_time}", "link": "${source.aunox_link}",
              "what": "${source.aunox_level_name}, ${source.aunox_rule} from ${source.aunox_source_name} (${source.aunox_source_ip})",
              "source_ip": "${source.aunox_source_ip}"}
    entities = [_entity("notification", mail, {
        "title": _s("aunox mail"), "description": _s("Mail for the alerts of Aurum NOX. Recipients can be changed here."),
        "config": {"type": "email-notification-v1", "sender": _s(""),            # empty: the sender from Graylog's own settings
                   "subject": _s("${if event.fields.site}[${event.fields.site}] ${end}${event_definition_title}${if event.fields.what}: ${event.fields.what}${end}"),
                   "body_template": _s(MAIL_BODY), "html_body_template": _s(""), "email_recipients": list(to), "user_recipients": [],
                   "time_zone": _s("UTC")}})]

    def alert(title: str, text: str, query: str, priority: int, minutes: int, quiet: int = 0, count: tuple | None = None) -> None:
        """One mail per message, or with `count` when that many arrive. `quiet`: minutes before the same source (or fault) mails again."""
        left = {"expr": "number-ref", "ref": "count()"}
        entities.append(_entity("event_definition", _id("alert-" + title), {
            "title": _s(title), "description": _s(text), "priority": _i(priority), "alert": _b(True),
            "config": {"type": "aggregation-v1", "query": _s("log_source:aunox AND " + query), "query_parameters": [], "filters": [], "streams": [],
                       "group_by": [], "series": [{"type": "count", "id": "count()", "field": None}] if count else [],
                       "conditions": {"expression": {"expr": count[0], "left": left, "right": {"expr": "number", "value": count[1]}} if count else None},
                       "search_within_ms": minutes * 60000, "execute_every_ms": minutes * 60000,        # equal: every message is searched once
                       "use_cron_scheduling": False, "event_limit": 0 if count else 100},
            "field_spec": {} if count else {k: {"data_type": "string", "providers": [{"type": "template-v1", "template": v, "require_values": False}]}
                                            for k, v in fields.items()},
            "key_spec": ["source_ip"] if quiet and not count else [],
            "notification_settings": {"grace_period_ms": quiet * 60000, "backlog_size": 5},
            "notifications": [{"notification_id": _s(mail), "notification_parameters": None}], "storage": [], "is_scheduled": _b(True)}))

    alarm, status = "aunox_type:alarm AND ", "aunox_type:status"
    alert("aunox: serious", "A login succeeded after guessing, or one source scanned and guessed passwords.", alarm + "aunox_level:>=3", 3, 1)
    alert("aunox: password guessing", "Repeated failed logins from inside, or against Microsoft 365. From the Internet they are too common for mail.",
          alarm + "aunox_level:2 AND (aunox_inside:yes OR _exists_:tenant)", 2, 1, 60)
    alert("aunox: scan from inside", "One of your own hosts scans the network.", alarm + "aunox_level:1 AND aunox_inside:yes", 2, 1, 60)
    alert("aunox: errors", "aunox reports a fault, for example no NetFlow or no logs for 10 minutes.", status + " AND aunox_state:error", 2, 15, 360, (">=", 2))
    alert("aunox: silent", "No status message from aunox in 15 minutes.", status, 3, 15, 360, ("<", 1))
    pack = _pack("mail", f"Mail alerts for Aurum NOX (v{__version__})",
                 "Alerts for attacks, faults and silence of Aurum NOX, and the mail notification they use. Graylog needs a mail server in its "
                 "own configuration (transport_email_*), and aunox must send its alarms to this Graylog.", entities, "", 0, rev=MAIL_REV * 1000 + rev)
    pack["parameters"] = []
    return pack


def logs_pack(host: str, port: int, key: str, alarm_port: int, to: list[str]) -> dict:
    """Everything for the Graylog that holds the logs. A secret, like alarms_pack. The caller sets the revision."""
    pack = events_pack(host, port)
    pack.update(id=_id("pack-logs"), name="Aurum NOX logs and alarms", rev=1,
                summary=f"Logs to Aurum NOX, its alarms back, mail about them (v{__version__})",
                description=pack["description"].replace("Install on every Graylog that holds such logs. ", "")
                + " Also the input for the alarms of aunox" + (" and alerts that send mail." if to else ".")
                + " Contains the key of that input: delete the file after installing it.")
    pack["entities"] += alarms_pack(key, 1, alarm_port)["entities"] + (mail_pack(to)["entities"] if to else [])
    return pack


# name of the configuration -> the collector of Graylog Sidecar it is for; Graylog knows these by name and system
APPS = {"aunox-mssql": ("winlogbeat", "windows"), "aunox-iis": ("filebeat", "windows"),
        "aunox-postgresql-windows": ("filebeat", "windows"), "aunox-postgresql-linux": ("filebeat", "linux")}
APPS_REV = 1        # raise it when a file in graylog/sidecar changes


def apps_pack() -> dict:
    """Sidecar configurations for the logs of applications. A pack of its own: uninstalling a pack removes its
    configurations and with them their assignment to servers, and the other packs change more often."""
    entities, colors = [], {"winlogbeat": "#5aa9ff", "filebeat": "#2dd4bf"}
    for name, system in dict.fromkeys(APPS.values()):
        win = system == "windows"
        program = f"C:\\Program Files\\Graylog\\sidecar\\{name}.exe" if win else f"/usr/lib/graylog-sidecar/{name}"
        # taken only by a Graylog that has no such collector; normally the one it has is used and stays as it is
        entities.append(_entity("sidecar_collector", _id(f"collector-{name}-{system}"), {
            "name": _s(name), "service_type": _s("svc" if win else "exec"), "node_operating_system": _s(system), "executable_path": _s(program),
            "execute_parameters": _s('-c "%s"' if win else "-c  %s"), "validation_parameters": _s('test config -c "%s"' if win else "test config -c %s"),
            "default_template": _s("")}))
    for app, (name, system) in APPS.items():
        entities.append(_entity("sidecar_collector_configuration", _id("sidecar-" + app), {
            "collector_id": _s(_id(f"collector-{name}-{system}")), "title": _s(app), "color": _s(colors[name]),
            "template": _s((SIDECAR_DIR / f"{app}.yml").read_text(encoding="utf-8"))}))
    pack = _pack("applications", f"Sidecar configurations for SQL Server, IIS and PostgreSQL (v{__version__})",
                 "Logins that failed, collected by Graylog Sidecar for Aurum NOX. After installing: System > Sidecars > Administration, "
                 "assign the configuration to the servers with that application, beside the ones they have. Needs a Beats input on port 5044.",
                 entities, "", 0, rev=APPS_REV)
    pack["parameters"] = []
    return pack

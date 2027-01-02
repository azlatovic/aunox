"""Problems from Zabbix. Zabbix sends each one to Graylog with the media type made here, Graylog passes it on like any
log, and aunox shows it on the page of the host and as a small mark on the graph. No alarm and no mail: Zabbix has its own."""

from __future__ import annotations

from .findings import _ip
from .gelf import field

SCRIPT = """try {
    var p = JSON.parse(value), problem = p.value !== '0';
    if (p.source !== '0') { throw 'only problems of triggers are sent'; }
    if (/^[1-9]/.test(p.update)) { return 'OK'; }          // a comment or an acknowledgement: nothing has changed
    var req = new HttpRequest();
    req.addHeader('Content-Type: application/json');
    req.addHeader('@HEADER@: ' + p.key);
    var answer = req.post(p.url, JSON.stringify({
        version: '1.1', host: p.host || 'zabbix', level: problem ? 4 : 6,
        short_message: (problem ? 'Problem: ' : 'Resolved: ') + p.name,
        _log_source: 'zabbix', _zabbix_eventid: p.eventid, _zabbix_status: problem ? 'problem' : 'resolved',
        _zabbix_severity: Number(p.severity), _zabbix_problem: p.name, _zabbix_ip: p.ip
    }));
    if (req.getStatus() !== 202) { throw 'Graylog answered ' + req.getStatus() + ' ' + String(answer).slice(0, 200); }
    return 'OK';
} catch (error) {
    Zabbix.log(3, '[Aurum NOX] ' + error);
    throw 'Not sent: ' + error;
}
"""


def media_type(url: str, header: str, key: str) -> str:
    """The media type as a file for Zabbix 7.0 and newer. Contains the key of the input: a secret."""
    q = lambda v: "'" + str(v).replace("'", "''") + "'"          # noqa: E731
    params = {"eventid": "{EVENT.ID}", "host": "{HOST.NAME}", "ip": "{HOST.IP}", "key": key, "name": "{EVENT.NAME}", "severity": "{EVENT.NSEVERITY}",
              "source": "{EVENT.SOURCE}", "update": "{EVENT.UPDATE.STATUS}", "url": url, "value": "{EVENT.VALUE}"}
    out = ["zabbix_export:", "  version: '7.0'", "  media_types:", "    - name: 'Aurum NOX'", "      type: WEBHOOK", "      parameters:"]
    for k, v in params.items():
        out += [f"        - name: {k}", f"          value: {q(v)}"]
    out += ["      max_sessions: '0'", "      script: |"]
    out += ["        " + line if line else "" for line in SCRIPT.replace("@HEADER@", header).splitlines()]
    out += ["      description: 'Sends problems to Graylog, which passes them on to Aurum NOX.'", "      message_templates:"]
    for mode, word in (("PROBLEM", "Problem"), ("RECOVERY", "Resolved")):
        out += ["        - event_source: TRIGGERS", f"          operation_mode: {mode}", f"          subject: '{word}: {{EVENT.NAME}}'",
                f"          message: '{word}: {{EVENT.NAME}}'"]
    return "\n".join(out) + "\n"


def problem_from_message(msg: dict) -> dict | None:
    event = str(field(msg, "zabbix_eventid", "") or "")
    if not event.isdigit():
        return None
    try:
        severity = min(5, max(0, int(float(field(msg, "zabbix_severity", 0) or 0))))
    except (TypeError, ValueError):
        severity = 0
    return {"id": event[:20], "open": str(field(msg, "zabbix_status", "") or "") == "problem", "severity": severity,
            "host": str(msg.get("host") or field(msg, "source") or "").strip()[:120], "ip": _ip(field(msg, "zabbix_ip")),
            "text": str(field(msg, "zabbix_problem", "") or msg.get("short_message") or msg.get("message") or "")[:300]}

